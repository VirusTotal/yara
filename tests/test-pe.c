#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <yara.h>

#include "util.h"

// Memory block iterator that allocates a fresh buffer on every fetch_data call
// and poisons + frees the previous block's buffer. Any module retaining
// pointers into fetched block data across fetches will read poisoned/freed
// memory.
#define TRANSIENT_BLOCK_SIZE 4096

typedef struct
{
  uint64_t base;
  const uint8_t* data;
  size_t size;
} TRANSIENT_BLOCK_SPEC;

typedef struct
{
  const TRANSIENT_BLOCK_SPEC* specs;
  size_t num_specs;
  size_t index;
  uint64_t total_size;
  uint8_t* current_buf;
  size_t current_buf_size;
  YR_MEMORY_BLOCK block;
} TRANSIENT_BLOCKS_CTX;

static void transient_blocks_release(TRANSIENT_BLOCKS_CTX* ctx)
{
  if (ctx->current_buf != NULL)
  {
    memset(ctx->current_buf, 0xAA, ctx->current_buf_size);
    free(ctx->current_buf);
    ctx->current_buf = NULL;
    ctx->current_buf_size = 0;
  }
}

static const uint8_t* transient_blocks_fetch_data(YR_MEMORY_BLOCK* block)
{
  TRANSIENT_BLOCKS_CTX* ctx = (TRANSIENT_BLOCKS_CTX*) block->context;
  const TRANSIENT_BLOCK_SPEC* spec = &ctx->specs[ctx->index - 1];

  transient_blocks_release(ctx);

  ctx->current_buf = (uint8_t*) malloc(spec->size);
  assert_true_expr(ctx->current_buf != NULL);
  memcpy(ctx->current_buf, spec->data, spec->size);
  ctx->current_buf_size = spec->size;

  return ctx->current_buf;
}

static YR_MEMORY_BLOCK* transient_blocks_next(
    YR_MEMORY_BLOCK_ITERATOR* iterator)
{
  TRANSIENT_BLOCKS_CTX* ctx = (TRANSIENT_BLOCKS_CTX*) iterator->context;

  if (ctx->index >= ctx->num_specs)
    return NULL;

  const TRANSIENT_BLOCK_SPEC* spec = &ctx->specs[ctx->index++];
  ctx->block.base = spec->base;
  ctx->block.size = spec->size;

  return &ctx->block;
}

static YR_MEMORY_BLOCK* transient_blocks_first(
    YR_MEMORY_BLOCK_ITERATOR* iterator)
{
  TRANSIENT_BLOCKS_CTX* ctx = (TRANSIENT_BLOCKS_CTX*) iterator->context;
  ctx->index = 0;
  return transient_blocks_next(iterator);
}

static uint64_t transient_blocks_file_size(YR_MEMORY_BLOCK_ITERATOR* iterator)
{
  return ((TRANSIENT_BLOCKS_CTX*) iterator->context)->total_size;
}

static int matches_transient_blocks(
    char* rule,
    const TRANSIENT_BLOCK_SPEC* specs,
    size_t num_specs,
    uint64_t total_size,
    int flags)
{
  YR_RULES* rules;
  YR_SCANNER* scanner;
  YR_MEMORY_BLOCK_ITERATOR iterator;
  TRANSIENT_BLOCKS_CTX ctx = {0};
  struct COUNTERS counters = {0};

  assert_true_expr(compile_rule(rule, &rules) == ERROR_SUCCESS);
  assert_true_expr(yr_scanner_create(rules, &scanner) == ERROR_SUCCESS);

  ctx.specs = specs;
  ctx.num_specs = num_specs;
  ctx.total_size = total_size;
  ctx.block.context = &ctx;
  ctx.block.fetch_data = transient_blocks_fetch_data;

  iterator.context = &ctx;
  iterator.first = transient_blocks_first;
  iterator.next = transient_blocks_next;
  iterator.file_size = total_size > 0 ? transient_blocks_file_size : NULL;
  iterator.last_error = ERROR_SUCCESS;

  yr_scanner_set_callback(scanner, count, &counters);
  yr_scanner_set_flags(scanner, flags | SCAN_FLAGS_NO_TRYCATCH);
  assert_true_expr(
      yr_scanner_scan_mem_blocks(scanner, &iterator) == ERROR_SUCCESS);

  transient_blocks_release(&ctx);
  yr_scanner_destroy(scanner);
  yr_rules_destroy(rules);

  return counters.rules_matching;
}

static int matches_file_transient_chunks(char* rule, char* filename)
{
  char* buf;
  int sz = read_file(prefix_top_srcdir(filename), &buf);

  assert_true_expr(sz > TRANSIENT_BLOCK_SIZE);

  size_t num_blocks = ((size_t) sz + TRANSIENT_BLOCK_SIZE - 1) /
                      TRANSIENT_BLOCK_SIZE;
  TRANSIENT_BLOCK_SPEC* specs = (TRANSIENT_BLOCK_SPEC*) malloc(
      num_blocks * sizeof(TRANSIENT_BLOCK_SPEC));
  assert_true_expr(specs != NULL);

  for (size_t i = 0; i < num_blocks; i++)
  {
    size_t offset = i * TRANSIENT_BLOCK_SIZE;
    size_t remaining = (size_t) sz - offset;
    specs[i].base = offset;
    specs[i].data = (const uint8_t*) buf + offset;
    specs[i].size = remaining > TRANSIENT_BLOCK_SIZE ? TRANSIENT_BLOCK_SIZE
                                                     : remaining;
  }

  int matches = matches_transient_blocks(rule, specs, num_blocks, sz, 0);

  free(specs);
  free(buf);

  return matches;
}

int main(int argc, char** argv)
{
  int result = 0;

  YR_DEBUG_INITIALIZE();
  YR_DEBUG_FPRINTF(1, stderr, "+ %s() { // in %s\n", __FUNCTION__, argv[0]);

  init_top_srcdir();

  yr_initialize();

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.is_pe \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          not pe.is_pe \
      }",
      "tests/data/tiny-macho");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(\"KERNEL32.dll\", \"DeleteCriticalSection\") \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(\"KERNEL32.dll\", \"DeleteCriticalSection\") \
      }",
      "tests/data/tiny-idata-51ff");

  // The imports are so corrupted that we can not parse any of them.
  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.number_of_imports == 0 and pe.number_of_imported_functions == 0 \
      }",
      "tests/data/tiny-idata-5200");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(/.*/, /.*CriticalSection/) == 4 \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(/kernel32\\.dll/i, /.*/) == 21 \
      }",
      "tests/data/tiny");

  ///////////////////////////////

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(pe.IMPORT_STANDARD, \"KERNEL32.dll\", \"DeleteCriticalSection\") \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(pe.IMPORT_STANDARD, \"KERNEL32.dll\", \"DeleteCriticalSection\") \
      }",
      "tests/data/tiny-idata-51ff");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(pe.IMPORT_STANDARD, /.*/, /.*CriticalSection/) == 4 \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(pe.IMPORT_STANDARD, /kernel32\\.dll/i, /.*/) == 21 \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.number_of_imports == 2 and\
          pe.number_of_imported_functions == 48\
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(pe.IMPORT_DELAYED, \"USER32.dll\", \"MessageBoxA\") \
      }",
      "tests/data/pe_imports");

  assert_false_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
            pe.imports(pe.IMPORT_DELAYED, \"KERNEL32.dll\", \"DeleteCriticalSection\") \
      }",
      "tests/data/pe_imports");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(pe.IMPORT_DELAYED, /.*/, /Message.*/) == 2 \
      }",
      "tests/data/pe_imports");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(pe.IMPORT_DELAYED, /USER32\\.dll/i, /.*BoxA/) == 1 \
      }",
      "tests/data/pe_imports");

  assert_false_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(pe.IMPORT_DELAYED, /.*/, /.*CriticalSection/) \
      }",
      "tests/data/pe_imports");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.number_of_delayed_imports == 1 and\
          pe.number_of_delayed_imported_functions == 2\
      }",
      "tests/data/pe_imports");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(pe.IMPORT_ANY, \"KERNEL32.dll\", \"DeleteCriticalSection\") and \
          pe.imports(pe.IMPORT_ANY, \"USER32.dll\", \"MessageBoxA\") \
      }",
      "tests/data/pe_imports");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(pe.IMPORT_ANY, \"KERNEL32.dll\", \"DeleteCriticalSection\") \
      }",
      "tests/data/tiny-idata-51ff");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(pe.IMPORT_ANY, /.*/, /.*CriticalSection/) == 4 \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imports(pe.IMPORT_ANY, /kernel32\\.dll/i, /.*/) == 21 \
      }",
      "tests/data/tiny");

  assert_true_rule(
      "import \"pe\" \
      rule test { \
        condition: \
          ( \
            pe.IMPORT_ANY & (pe.IMPORT_STANDARD | pe.IMPORT_DELAYED) \
          ) == (pe.IMPORT_STANDARD | pe.IMPORT_DELAYED)\
      }",
      "")

      assert_true_rule_file(
          "import \"pe\" \
      rule test { \
        condition: \
          pe.number_of_sections == 7 \
      }",
          "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.entry_point == 0x14E0 \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.entry_point_raw == 0x1380 \
      }",
      "tests/data/mtxex.dll");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.linker_version.major == 2 and \
          pe.linker_version.minor == 26 \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.sections[0].name == \".text\" and \
          pe.sections[1].name == \".data\" and \
          pe.sections[2].name == \".rdata\" and \
          pe.sections[3].name == \".bss\" and \
          pe.sections[4].name == \".idata\" and \
          pe.sections[5].name == \".CRT\" and \
          pe.sections[6].name == \".tls\" \
      }",
      "tests/data/tiny");

#if defined(HAVE_LIBCRYPTO) || defined(HAVE_WINCRYPT_H) || \
    defined(HAVE_COMMONCRYPTO_COMMONCRYPTO_H)

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imphash() == \"1720bf764274b7a4052bbef0a71adc0d\" \
      }",
      "tests/data/tiny");

  // Make sure imports with no ordinal and an empty name are skipped. This is
  // consistent with the behavior of pefile.
  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imphash() == \"b441b7fd09648ae6a06cea0e090128d6\" \
      }",
      "tests/data/tiny_empty_import_name");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.imphash() == \"d49b7870cb53f29ec3f42b11cc8bea8b\" \
      }",
      "tests/data/"
      "e3d45a2865818756068757d7e319258fef40dad54532ee4355b86bc129f27345");

#endif

#if defined(HAVE_LIBCRYPTO)

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.is_signed and \
          pe.number_of_signatures == 1 and \
          pe.signatures[0].thumbprint == \"c1bf1b8f751bf97626ed77f755f0a393106f2454\" and \
          pe.signatures[0].subject == \"/C=US/ST=California/L=Menlo Park/O=Quicken, Inc./OU=Operations/CN=Quicken, Inc.\" and \
          pe.signatures[0].verified and \
          pe.signatures[0].digest_alg == \"sha1\" and \
          pe.signatures[0].digest == \"f4ca190ec9052243b8882d492b1c12d04da7817f\" and \
          pe.signatures[0].algorithm == \"sha256WithRSAEncryption\" and \
          pe.signatures[0].algorithm_oid == \"1.2.840.113549.1.1.11\" and \
          pe.signatures[0].file_digest == \"f4ca190ec9052243b8882d492b1c12d04da7817f\" and \
          pe.signatures[0].number_of_certificates == 4 and \
          pe.signatures[0].certificates[0].not_after == 1609372799 and \
          pe.signatures[0].certificates[0].not_before == 1356048000 and \
          pe.signatures[0].certificates[0].version == 3 and \
          pe.signatures[0].certificates[0].serial == \"7e:93:eb:fb:7c:c6:4e:59:ea:4b:9a:77:d4:06:fc:3b\"  and \
          pe.signatures[0].certificates[0].algorithm == \"sha1WithRSAEncryption\"  and \
          pe.signatures[0].certificates[0].algorithm_oid == \"1.2.840.113549.1.1.5\" and \
          pe.signatures[0].certificates[0].thumbprint == \"6c07453ffdda08b83707c09b82fb3d15f35336b1\"  and \
          pe.signatures[0].certificates[0].issuer == \"/C=ZA/ST=Western Cape/L=Durbanville/O=Thawte/OU=Thawte Certification/CN=Thawte Timestamping CA\"  and \
          pe.signatures[0].certificates[0].subject == \"/C=US/O=Symantec Corporation/CN=Symantec Time Stamping Services CA - G2\"  and \
          pe.signatures[0].certificates[1].not_after == 1609286399 and \
          pe.signatures[0].certificates[1].not_before == 1350518400 and \
          pe.signatures[0].certificates[1].version == 3 and \
          pe.signatures[0].certificates[1].serial == \"0e:cf:f4:38:c8:fe:bf:35:6e:04:d8:6a:98:1b:1a:50\"  and \
          pe.signatures[0].certificates[1].algorithm == \"sha1WithRSAEncryption\"  and \
          pe.signatures[0].certificates[1].algorithm_oid == \"1.2.840.113549.1.1.5\" and \
          pe.signatures[0].certificates[1].thumbprint == \"65439929b67973eb192d6ff243e6767adf0834e4\"  and \
          pe.signatures[0].certificates[1].issuer == \"/C=US/O=Symantec Corporation/CN=Symantec Time Stamping Services CA - G2\"  and \
          pe.signatures[0].certificates[1].subject == \"/C=US/O=Symantec Corporation/CN=Symantec Time Stamping Services Signer - G4\"  and \
          pe.signatures[0].certificates[2].not_after == 1559692799 and \
          pe.signatures[0].certificates[2].not_before == 1491955200 and \
          pe.signatures[0].certificates[2].version == 3 and \
          pe.signatures[0].certificates[2].serial == \"21:bd:b2:cb:ec:e5:43:1e:24:f7:56:74:d6:0e:9c:1d\"  and \
          pe.signatures[0].certificates[2].algorithm == \"sha256WithRSAEncryption\"  and \
          pe.signatures[0].certificates[2].algorithm_oid == \"1.2.840.113549.1.1.11\" and \
          pe.signatures[0].certificates[2].thumbprint == \"c1bf1b8f751bf97626ed77f755f0a393106f2454\"  and \
          pe.signatures[0].certificates[2].issuer == \"/C=US/O=Symantec Corporation/OU=Symantec Trust Network/CN=Symantec Class 3 SHA256 Code Signing CA\"  and \
          pe.signatures[0].certificates[2].subject == \"/C=US/ST=California/L=Menlo Park/O=Quicken, Inc./OU=Operations/CN=Quicken, Inc.\"  and \
          pe.signatures[0].certificates[3].not_after == 1702166399 and \
          pe.signatures[0].certificates[3].not_before == 1386633600 and \
          pe.signatures[0].certificates[3].version == 3 and \
          pe.signatures[0].certificates[3].serial == \"3d:78:d7:f9:76:49:60:b2:61:7d:f4:f0:1e:ca:86:2a\"  and \
          pe.signatures[0].certificates[3].algorithm == \"sha256WithRSAEncryption\"  and \
          pe.signatures[0].certificates[3].algorithm_oid == \"1.2.840.113549.1.1.11\" and \
          pe.signatures[0].certificates[3].thumbprint == \"007790f6561dad89b0bcd85585762495e358f8a5\"  and \
          pe.signatures[0].certificates[3].issuer == \"/C=US/O=VeriSign, Inc./OU=VeriSign Trust Network/OU=(c) 2006 VeriSign, Inc. - For authorized use only/CN=VeriSign Class 3 Public Primary Certification Authority - G5\"  and \
          pe.signatures[0].certificates[3].subject == \"/C=US/O=Symantec Corporation/OU=Symantec Trust Network/CN=Symantec Class 3 SHA256 Code Signing CA\"  and \
          pe.signatures[0].signer_info.digest == \"845555fec6e472a43b0714911d6c452a092e9632\"  and \
          pe.signatures[0].signer_info.digest_alg == \"sha1\"  and \
          pe.signatures[0].signer_info.length_of_chain == 2  and \
          pe.signatures[0].signer_info.chain[0].not_after == 1559692799 and \
          pe.signatures[0].signer_info.chain[0].not_before == 1491955200 and \
          pe.signatures[0].signer_info.chain[0].version == 3 and \
          pe.signatures[0].signer_info.chain[0].serial == \"21:bd:b2:cb:ec:e5:43:1e:24:f7:56:74:d6:0e:9c:1d\"  and \
          pe.signatures[0].signer_info.chain[0].algorithm == \"sha256WithRSAEncryption\"  and \
          pe.signatures[0].signer_info.chain[0].algorithm_oid == \"1.2.840.113549.1.1.11\" and \
          pe.signatures[0].signer_info.chain[0].thumbprint == \"c1bf1b8f751bf97626ed77f755f0a393106f2454\"  and \
          pe.signatures[0].signer_info.chain[0].issuer == \"/C=US/O=Symantec Corporation/OU=Symantec Trust Network/CN=Symantec Class 3 SHA256 Code Signing CA\"  and \
          pe.signatures[0].signer_info.chain[0].subject == \"/C=US/ST=California/L=Menlo Park/O=Quicken, Inc./OU=Operations/CN=Quicken, Inc.\"  and \
          pe.signatures[0].signer_info.chain[1].not_after == 1702166399 and \
          pe.signatures[0].signer_info.chain[1].not_before == 1386633600 and \
          pe.signatures[0].signer_info.chain[1].version == 3 and \
          pe.signatures[0].signer_info.chain[1].serial == \"3d:78:d7:f9:76:49:60:b2:61:7d:f4:f0:1e:ca:86:2a\"  and \
          pe.signatures[0].signer_info.chain[1].algorithm == \"sha256WithRSAEncryption\"  and \
          pe.signatures[0].signer_info.chain[1].algorithm_oid == \"1.2.840.113549.1.1.11\" and \
          pe.signatures[0].signer_info.chain[1].thumbprint == \"007790f6561dad89b0bcd85585762495e358f8a5\"  and \
          pe.signatures[0].signer_info.chain[1].issuer == \"/C=US/O=VeriSign, Inc./OU=VeriSign Trust Network/OU=(c) 2006 VeriSign, Inc. - For authorized use only/CN=VeriSign Class 3 Public Primary Certification Authority - G5\"  and \
          pe.signatures[0].signer_info.chain[1].subject == \"/C=US/O=Symantec Corporation/OU=Symantec Trust Network/CN=Symantec Class 3 SHA256 Code Signing CA\"  and \
          pe.signatures[0].number_of_countersignatures == 1  and \
          pe.signatures[0].countersignatures[0].length_of_chain == 2  and \
          pe.signatures[0].countersignatures[0].digest == \"9fa1188e4c656d86e2d7fa133ee8138ac1ec4ec1\"  and \
          pe.signatures[0].countersignatures[0].digest_alg == \"sha1\"  and \
          pe.signatures[0].countersignatures[0].sign_time == 1528216551  and \
          pe.signatures[0].countersignatures[0].verified  and \
          pe.signatures[0].countersignatures[0].chain[0].not_after == 1609286399 and \
          pe.signatures[0].countersignatures[0].chain[0].not_before == 1350518400 and \
          pe.signatures[0].countersignatures[0].chain[0].version == 3 and \
          pe.signatures[0].countersignatures[0].chain[0].serial == \"0e:cf:f4:38:c8:fe:bf:35:6e:04:d8:6a:98:1b:1a:50\"  and \
          pe.signatures[0].countersignatures[0].chain[0].algorithm == \"sha1WithRSAEncryption\"  and \
          pe.signatures[0].countersignatures[0].chain[0].algorithm_oid == \"1.2.840.113549.1.1.5\" and \
          pe.signatures[0].countersignatures[0].chain[0].thumbprint == \"65439929b67973eb192d6ff243e6767adf0834e4\"  and \
          pe.signatures[0].countersignatures[0].chain[0].issuer == \"/C=US/O=Symantec Corporation/CN=Symantec Time Stamping Services CA - G2\"  and \
          pe.signatures[0].countersignatures[0].chain[0].subject == \"/C=US/O=Symantec Corporation/CN=Symantec Time Stamping Services Signer - G4\"  and \
          pe.signatures[0].countersignatures[0].chain[1].not_after == 1609372799 and \
          pe.signatures[0].countersignatures[0].chain[1].not_before == 1356048000 and \
          pe.signatures[0].countersignatures[0].chain[1].version == 3 and \
          pe.signatures[0].countersignatures[0].chain[1].serial == \"7e:93:eb:fb:7c:c6:4e:59:ea:4b:9a:77:d4:06:fc:3b\"  and \
          pe.signatures[0].countersignatures[0].chain[1].algorithm == \"sha1WithRSAEncryption\"  and \
          pe.signatures[0].countersignatures[0].chain[1].algorithm_oid == \"1.2.840.113549.1.1.5\" and \
          pe.signatures[0].countersignatures[0].chain[1].thumbprint == \"6c07453ffdda08b83707c09b82fb3d15f35336b1\"  and \
          pe.signatures[0].countersignatures[0].chain[1].issuer == \"/C=ZA/ST=Western Cape/L=Durbanville/O=Thawte/OU=Thawte Certification/CN=Thawte Timestamping CA\"  and \
          pe.signatures[0].countersignatures[0].chain[1].subject == \"/C=US/O=Symantec Corporation/CN=Symantec Time Stamping Services CA - G2\" \
      }",
      "tests/data/"
      "079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          not pe.is_signed \
      }",
      "tests/data/"
      "e3d45a2865818756068757d7e319258fef40dad54532ee4355b86bc129f27345");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.is_signed \
      }",
      "tests/data/"
      "3b8b90159fa9b6048cc5410c5d53f116943564e4d05b04a843f9b3d0540d0c1c");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.number_of_signatures == 2 \
      }",
      "tests/data/"
      "3b8b90159fa9b6048cc5410c5d53f116943564e4d05b04a843f9b3d0540d0c1c");

  // The messageDigest in SpcIndirectDataContent names sha256 but carries a
  // single digest byte, so the stored digest is shorter than the algorithm's
  // output size.
  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.number_of_signatures == 1 and \
          pe.signatures[0].digest_alg == \"sha256\" and \
          not pe.signatures[0].verified \
      }",
      "tests/data/authenticode_short_digest");

#endif

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.section_index(\".text\") == 0 \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.section_index(pe.entry_point) == 0 \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.is_32bit() and not pe.is_64bit() \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.checksum == 0xA8DC \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.checksum == pe.calculate_checksum() \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.overlay.offset == 0x8000 and pe.overlay.size == 7 \
      }",
      "tests/data/tiny-overlay");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.overlay.offset == 0 and pe.overlay.size == 0 \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.pdb_path == \"D:\\\\workspace\\\\2018_R9_RelBld\\\\target\\\\checkout\\\\custprof\\\\Release\\\\custprof.pdb\" \
      }",
      "tests/data/"
      "079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.pdb_path == \"/Users/runner/work/OpenCorePkg/OpenCorePkg/UDK/Build/OpenCorePkg/DEBUG_XCODE5/X64/OpenCorePkg/Application/ChipTune/ChipTune/DEBUG/ChipTune.dll\" \
      }",
      "tests/data/ChipTune.efi");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.pdb_path == \"2AC71AF3-A338-495C-834E-977A6DD5C6FD\" \
      }",
      "tests/data/"
      "6c2abf4b80a87e63eee2996e5cea8f004d49ec0c1806080fa72e960529cba14c");

  assert_false_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.checksum == pe.calculate_checksum() \
      }",
      "tests/data/tiny-idata-51ff");

  /*
   * mtxex.dll is
   * 23e72ce7e9cdbc80c0095484ebeb02f56b21e48fd67044e69e7a2ae76db631e5, which was
   * taken from a Windows 10 install. The details of which are: export_timestamp
   * = 1827812126 dll_name = "mtxex.dll" number_of_exports = 4 export_details
   *            [0]
   *                    offset = 1072
   *                    name = "DllGetClassObject"
   *                    forward_name = YR_UNDEFINED
   *                    ordinal = 1
   *            [1]
   *                    offset = YR_UNDEFINED
   *                    name = "GetObjectContext"
   *                    forward_name = "COMSVCS.GetObjectContext"
   *                    ordinal = 2
   *            [2]
   *                    offset = YR_UNDEFINED
   *                    name = "MTSCreateActivity"
   *                    forward_name = "COMSVCS.MTSCreateActivity"
   *                    ordinal = 3
   *            [3]
   *                    offset = YR_UNDEFINED
   *                    name = "SafeRef"
   *                    forward_name = "COMSVCS.SafeRef"
   *                    ordinal = 4
   */
  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.number_of_exports == 4 and \
          pe.dll_name == \"mtxex.dll\" and \
          pe.export_timestamp == 1827812126 and \
          pe.export_details[0].offset == 1072 and \
          pe.export_details[0].name == \"DllGetClassObject\" and \
          pe.export_details[0].ordinal == 1 and \
          pe.export_details[0].rva == 0x1030 and \
          pe.export_details[1].rva == 0x267d and \
          pe.export_details[2].rva == 0x26a8 and \
          pe.export_details[3].rva == 0x26ca and \
          pe.export_details[1].forward_name == \"COMSVCS.GetObjectContext\" \
      }",
      "tests/data/mtxex.dll");
  /*
   * mtxex_modified_rsrc_rva.dll is a modified copy of mtxex.dll from a Windows
   * 10 install. The modification was to change the RVA of the only resource to
   * be invalid (it was changed to be 0x41585300), to ensure we are still
   * parsing resources even if the RVA does not have a corresponding file
   * offset.
   */
  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.number_of_resources == 1 and \
          pe.resources[0].rva == 5462081 and \
          pe.resources[0].length == 888 \
      }",
      "tests/data/mtxex_modified_rsrc_rva.dll");

  // Make sure exports function is case insensitive (historically this has been
  // the case) and supports ordinals...
  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.exports(\"saferef\") and \
          pe.exports(4) and \
          pe.exports(/mtscreateactivity/i) \
      }",
      "tests/data/mtxex.dll");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.exports_index(\"MTSCreateActivity\") == 2 and \
          pe.exports_index(3) == 2 and \
          pe.exports_index(/mtscreateactivity/i) == 2 \
      }",
      "tests/data/mtxex.dll");

  // mtxex_export_name_at_end.dll is mtxex.dll with the export directory Name
  // RVA changed from 0x2650 to 0x61f6, pointing at a copy of "mtxex.dll" in the
  // last ten bytes of the file.
  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.number_of_exports == 4 and \
          pe.dll_name == \"mtxex.dll\" and \
          pe.export_details[0].name == \"DllGetClassObject\" and \
          pe.exports(\"SafeRef\") \
      }",
      "tests/data/mtxex_export_name_at_end.dll");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.export_details[0].name == \"CP_PutItem\" and \
          pe.export_details[0].rva == 0x106c \
      }",
      "tests/data/"
      "079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885.upx");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.rich_signature.toolid(157, 40219) == 1 and \
          pe.rich_signature.toolid(1, 0) > 40 and pe.rich_signature.toolid(1, 0) < 45 and \
          pe.rich_signature.version(30319) and \
          pe.rich_signature.version(40219, 170) == 11 \
      }",
      "tests/data/"
      "079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.rich_signature.version_data == \"\\x1b\\x9d\\x9c\\x00\\x1b\\x9d\\x9e\\x00\\x1b\\x9d\\xaa\\x00ov\\xab\\x00\\x09x\\x93\\x00\\x00\\x00\\x01\\x00\\x1b\\x9d\\xab\\x00\\x1b\\x9d\\x9b\\x00\\x1b\\x9d\\x9a\\x00\\x1b\\x9d\\x9d\\x00\" \
      }",
      "tests/data/"
      "079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885");

  // This is the first 840 bytes (just enough to make sure the rich header is
  // parsed) of
  // 3593d3d08761d8ddc269dde945c0cb07e5cef5dd46ad9eefc22d17901f542093.
  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.rich_signature.offset == 0x200 and \
          pe.rich_signature.length == 64 and \
          pe.rich_signature.key == 0x9f1d8511 and \
          pe.rich_signature.clear_data == \"DanS\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x01\\x00\\x11\\x00\\x00\\x00\\xc3\\x0f]\\x00\\x03\\x00\\x00\\x00\\x09x\\x95\\x00\\x01\\x00\\x00\\x00\\x09x\\x83\\x00\\x05\\x00\\x00\\x00\\x09x\\x94\\x00\\x01\\x00\\x00\\x00\\x09x\\x91\\x00\\x01\\x00\\x00\\x00\" \
      }",
      "tests/data/weird_rich");

  // The DanS marker sits one dword before Rich, so the header is shorter than
  // RICH_SIGNATURE. This used to underflow the rich_count computation; now it
  // is rejected and the file still parses as a PE.
  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.is_pe and pe.rich_signature.length == 4 \
      }",
      "tests/data/undersized_rich");

  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.language(0x09) and pe.locale(0x0409) \
      }",
      "tests/data/mtxex.dll");

  assert_true_rule_file(
      "import \"pe\" \
      rule version_info_catch \
      {\
          condition:\
            pe.number_of_version_infos  > 2 and\
            for any version in pe.version_info_list : ( \
              version.key == \"FileVersion\" and \
              version.value == \"27.1.9.33\" \
          ) \
      }",
      "tests/data/"
      "079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885");

  assert_true_rule_file(
      "import \"pe\" \
      rule iequals_comparison { \
        condition: \
          pe.sections[0].name != \".TEXT\" and \
          pe.sections[0].name iequals \".TEXT\" \
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      \
      rule import_details_catch \
      {\
          condition:\
            for any import_detail in pe.import_details: (\
                import_detail.library_name == \"MSVCR100.dll\" and\
                for any function in import_detail.functions : (\
                    function.name == \"_initterm\"\
                )\
            )\
      }",
      "tests/data/"
      "079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885");

  assert_true_rule_file(
      "import \"pe\" \
      \
      rule import_details_rva_32_v1_catch \
      {\
          condition:\
            for any import_detail in pe.import_details: (\
                import_detail.library_name == \"MSVCR100.dll\" and\
                for any function in import_detail.functions : (\
                    function.name == \"_initterm\" and\
                    function.rva == 0x3084 \
                )\
            )\
      }",
      "tests/data/"
      "079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885");

  assert_true_rule_file(
      "import \"pe\" \
      \
      rule import_details_rva_32_v2_catch \
      {\
          condition:\
            for any import_detail in pe.import_details: (\
                import_detail.library_name == \"KERNEL32.dll\" and\
                for any function in import_detail.functions : (\
                    function.name == \"QueryPerformanceCounter\" and\
                    function.rva == 0x3054 \
                )\
            )\
      }",
      "tests/data/"
      "079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885");

  assert_true_rule_file(
      "import \"pe\" \
      \
      rule import_details_rva_32_v3_catch \
      {\
          condition:\
            for any import_detail in pe.import_details: (\
                import_detail.library_name == \"KERNEL32.dll\" and\
                for any function in import_detail.functions : (\
                    function.name == \"CloseHandle\" and\
                    function.rva == 0xd10c \
                )\
            )\
      }",
      "tests/data/"
      "pe_imports");

  assert_true_rule_file(
      "import \"pe\" \
      \
      rule import_details_rva_64_v1_catch \
      {\
          condition:\
            for any import_detail in pe.import_details: (\
                import_detail.library_name == \"KERNEL32.dll\" and\
                for any function in import_detail.functions : (\
                    function.name == \"LoadLibraryExW\" and\
                    function.rva == 0x2118 \
                )\
            )\
      }",
      "tests/data/"
      "mtxex_modified_rsrc_rva.dll");

  assert_true_rule_file(
      "import \"pe\" \
      \
      rule import_details_rva_64_v2_catch \
      {\
          condition:\
            for any import_detail in pe.import_details: (\
                import_detail.library_name == \"KERNEL32.dll\" and\
                for any function in import_detail.functions : (\
                    function.name == \"GetCurrentProcessId\" and\
                    function.rva == 0x21a0 \
                )\
            )\
      }",
      "tests/data/"
      "mtxex_modified_rsrc_rva.dll");

  assert_true_rule_file(
      "import \"pe\" \
      \
      rule delayed_import_details_rva_32_v1_catch \
      {\
          condition:\
            for any import_detail in pe.delayed_import_details: (\
                import_detail.library_name == \"USER32.dll\" and\
                for any function in import_detail.functions : (\
                    function.name == \"MessageBoxA\" and\
                    function.rva == 0x13884 \
                )\
            )\
      }",
      "tests/data/"
      "pe_imports");

  assert_true_rule_file(
      "import \"pe\" \
      \
      rule delayed_import_details_rva_32_v2_catch \
      {\
          condition:\
            for any import_detail in pe.delayed_import_details: (\
                import_detail.library_name == \"USER32.dll\" and\
                for any function in import_detail.functions : (\
                    function.name == \"MessageBeep\" and\
                    function.rva == 0x13880 \
                )\
            )\
      }",
      "tests/data/"
      "pe_imports");

  assert_true_rule_file(
      "import \"pe\" \
      \
      rule import_delayed_import_details \
      {\
          condition:\
            for any import_detail in pe.delayed_import_details : (\
                import_detail.number_of_functions == 2 and\
                import_detail.library_name == \"USER32.dll\" and\
                for any function in import_detail.functions : (\
                    function.name == \"MessageBoxA\"\
                )\
            )\
      }",
      "tests/data/pe_imports");

  assert_true_rule_file(
      "import \"pe\" \
      \
      rule import_details \
      {\
          condition:\
            pe.number_of_imports == 2 and\
            pe.import_details[0].library_name == \"KERNEL32.dll\" and\
            pe.import_details[0].number_of_functions == 21 and\
            pe.import_details[0].functions[20].name == \"VirtualQuery\" and\
            pe.import_details[1].library_name == \"msvcrt.dll\" and\
            pe.import_details[1].number_of_functions == 27 and\
            pe.import_details[1].functions[26].name == \"vfprintf\"\
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      \
      rule zero_length_version_info_value \
      {\
          condition:\
            pe.number_of_version_infos == 12 and \
            pe.version_info[\"Comments\"] == \"\" and \
            pe.version_info[\"CompanyName\"] == \"\" and \
            pe.version_info[\"LegalTrademarks\"] == \"\" and \
            pe.version_info[\"PrivateBuild\"] == \"\" and \
            pe.version_info[\"SpecialBuild\"] == \"\" \
      }",
      "tests/data/"
      "ca21e1c32065352d352be6cde97f89c141d7737ea92434831f998080783d5386");

  assert_true_rule_file(
      "import \"pe\" \
      rule section_name_comparison { \
        condition: \
          for all section in pe.sections : ( \
              section.name == section.full_name \
          )\
      }",
      "tests/data/tiny");

  assert_true_rule_file(
      "import \"pe\" \
      rule section_name_comparison { \
        condition: \
          for any section in pe.sections : ( \
              section.name == \"/4\" and\
              section.full_name == \".debug_aranges\" \
          )\
      }",
      "tests/data/pe_mingw");

  // These are intentionally using DLL and function names with incorrect case
  // to be sure the string compare is case insensitive.
  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.import_rva(\"ptimagerw.dll\", \"ORD4\") == 254924 and \
          pe.import_rva(\"ptPDF417decode.dll\", 4) == 254948 \
      }",
      "tests/data/"
      "ca21e1c32065352d352be6cde97f89c141d7737ea92434831f998080783d5386");

  // These are intentionally using DLL and function names with incorrect case
  // to be sure the string compare is case insensitive.
  assert_true_rule_file(
      "import \"pe\" \
      rule test { \
        condition: \
          pe.delayed_import_rva(\"qdb.dll\", \"ORD116\") == \
          pe.delayed_import_rva(\"qdb.dll\", 116) \
      }",
      "tests/data/"
      "079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885");

  // The first 0x410 bytes of
  // c6f9709feccf42f2d9e22057182fe185f177fb9daaa2649b4669a24f2ee7e3ba are enough
  // to trigger the bug in https://github.com/VirusTotal/yara/pull/1561
  assert_true_rule_file(
      "import \"pe\" \
      rule rva_to_offset_weird_sections { \
        condition: \
          pe.rva_to_offset(4096) == 1024 \
      }",
      "tests/data/"
      "c6f9709feccf42f2d9e22057182fe185f177fb9daaa2649b4669a24f2ee7e3ba_0h_"
      "410h");

  assert_true_rule_file(
      "import \"pe\" \
      rule invalid_offset { \
        condition: \
          not defined pe.export_details[0].offset and  \
          not defined pe.export_details[7].offset and  \
          not defined pe.export_details[15].offset and \
          not defined pe.export_details[21].offset     \
      }",
      "tests/data/"
      "05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650");

  // The PE module must not retain pointers to fetched block data beyond
  // module_load (subsequent block fetches by other modules or functions like
  // math.entropy() invalidate previous blocks).
  assert_true_expr(
      matches_file_transient_chunks(
          "import \"pe\" \
          import \"math\" \
          rule test { \
            condition: \
              math.entropy(0, filesize) > 0 and \
              pe.is_64bit() and \
              not pe.is_32bit() and \
              pe.rva_to_offset(pe.sections[0].virtual_address) == \
                  pe.sections[0].raw_data_offset \
          }",
          "tests/data/"
          "3b8b90159fa9b6048cc5410c5d53f116943564e4d05b04a843f9b3d0540d0c1c") ==
      1);

  // Process-like scan with a PE at a non-zero base surrounded by other blocks.
  // Loading elf and calling math.entropy() fetch other blocks and free/poison
  // the PE block before condition evaluation runs is_32bit/is_64bit,
  // rva_to_offset, and calculate_checksum (called twice to test caching).
  {
    char* pe_buf;
    int pe_sz = read_file(prefix_top_srcdir("tests/data/tiny"), &pe_buf);
    assert_true_expr(pe_sz > 0);

    uint8_t pad_before[TRANSIENT_BLOCK_SIZE];
    uint8_t pad_after[TRANSIENT_BLOCK_SIZE];
    memset(pad_before, 'A', sizeof(pad_before));
    memset(pad_after, 'B', sizeof(pad_after));

    TRANSIENT_BLOCK_SPEC specs[3] = {
        {0x1000, pad_before, sizeof(pad_before)},
        {0x10000, (const uint8_t*) pe_buf, (size_t) pe_sz},
        {0x20000, pad_after, sizeof(pad_after)},
    };

    assert_true_expr(
        matches_transient_blocks(
            "import \"pe\" \
            import \"elf\" \
            import \"math\" \
            rule test { \
              condition: \
                math.entropy(0x20000, 4096) >= 0 and \
                pe.is_32bit() and \
                not pe.is_64bit() and \
                pe.rva_to_offset(pe.sections[0].virtual_address) == \
                    pe.sections[0].raw_data_offset and \
                pe.calculate_checksum() == pe.checksum and \
                pe.calculate_checksum() == 0xA8DC \
            }",
            specs,
            3,
            0,
            SCAN_FLAGS_PROCESS_MEMORY) == 1);

    // Truncating mid-section-table must still make pe.rva_to_offset() return
    // undefined even after pe->header has been cleared.
    assert_true_rule_blob_size(
        "import \"pe\" \
        rule test { \
          condition: \
            pe.is_pe and pe.is_32bit() and not defined pe.rva_to_offset(0) \
        }",
        pe_buf,
        0x200);

    free(pe_buf);
  }

  // When SectionAlignment is smaller than the page size, the Windows loader
  // ignores the section table and maps the file at ImageBase, so an RVA is
  // also a file offset even when it falls outside every section.
  assert_true_rule_file(
      "import \"pe\" \
      rule rva_to_offset_section_alignment_0x100 { \
        condition: \
          pe.rva_to_offset(0x14c0) == 0x14c0 and \
          pe.entry_point == 0x14c0 \
      }",
      "tests/data/pe_section_alignment_0x100");

  assert_true_rule_file(
      "import \"pe\" \
      rule entry_point_section_alignment_0x100 { \
        strings: \
          $first_bytes = {83 ec 0c c7 05 94 53 40 00 00 00} \
        condition: \
          $first_bytes at pe.entry_point \
      }",
      "tests/data/pe_section_alignment_0x100");

  // The same rule must work after module_load clears pe->header, so that
  // pe.rva_to_offset() reads SectionAlignment from the module object.
  {
    char* pe_buf;
    int pe_sz = read_file(
        prefix_top_srcdir("tests/data/pe_section_alignment_0x100"), &pe_buf);
    assert_true_expr(pe_sz > 0);

    TRANSIENT_BLOCK_SPEC spec = {0, (const uint8_t*) pe_buf, (size_t) pe_sz};

    assert_true_expr(
        matches_transient_blocks(
            "import \"pe\" \
            rule rva_to_offset_section_alignment_0x100_module { \
              condition: \
                pe.rva_to_offset(0x14c0) == 0x14c0 and \
                pe.entry_point == 0x14c0 \
            }",
            &spec,
            1,
            0,
            0) == 1);

    free(pe_buf);
  }

  yr_finalize();

  YR_DEBUG_FPRINTF(
      1, stderr, "} = %d // %s() in %s\n", result, __FUNCTION__, argv[0]);

  return result;
}

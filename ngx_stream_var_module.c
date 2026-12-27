
/*
 * Copyright (C) Hanada
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_stream.h>
#include <ngx_md5.h>
#include <ngx_sha1.h>

#if (NGX_EXPR)
#include <ngx_stream_expr_module.h>
#endif

#if (NGX_OPENSSL)
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#endif

#if (nginx_version >= 1031005)
#include <ngx_json_parse.h>
#elif (NGX_CJSON)
#include <cjson/cJSON.h>
#endif


#define NGX_STREAM_VAR_MAX_LEN          0x0fffffff
#define NGX_STREAM_VAR_FILE_MAX         1024
#define NGX_STREAM_VAR_NO_ARGS          0
#define NGX_STREAM_VAR_MAX_ARGS         (ngx_uint_t) -1
#define NGX_STREAM_VAR_NO_RULE          (ngx_uint_t) -1
#define NGX_STREAM_VAR_PAGE_SIZE        64

#if (NGX_OPENSSL)
#define NGX_STREAM_VAR_CIPHER_DATA      0
#define NGX_STREAM_VAR_CIPHER_KEY       1
#define NGX_STREAM_VAR_CIPHER_NAME      2
#define NGX_STREAM_VAR_CIPHER_IV        3
#define NGX_STREAM_VAR_CIPHER_AAD       4
#define NGX_STREAM_VAR_CIPHER_PADDING   5
#define NGX_STREAM_VAR_CIPHER_FORMAT    6
#define NGX_STREAM_VAR_CIPHER_ARGS      7
#define NGX_STREAM_VAR_CRYPTO_ARGS      10

#define NGX_STREAM_VAR_RSA_DATA         0
#define NGX_STREAM_VAR_RSA_KEY          1
#define NGX_STREAM_VAR_RSA_SIGNATURE    2
#define NGX_STREAM_VAR_RSA_PADDING      3
#define NGX_STREAM_VAR_RSA_HASH         4
#define NGX_STREAM_VAR_RSA_MGF1_HASH    5
#define NGX_STREAM_VAR_RSA_LABEL        6
#define NGX_STREAM_VAR_RSA_SALT_LENGTH  7
#define NGX_STREAM_VAR_RSA_PASSWORD     8
#define NGX_STREAM_VAR_RSA_ARGS         9
#endif


#define ngx_stream_var_isspace(c)                                            \
    ((c) == ' ' || (c) == '\t' || (c) == CR || (c) == LF)


typedef enum {
    NGX_STREAM_VAR_FUNC_SET = 0,
    NGX_STREAM_VAR_FUNC_LEN,
    NGX_STREAM_VAR_FUNC_FILE,
    NGX_STREAM_VAR_FUNC_UPPER,
    NGX_STREAM_VAR_FUNC_LOWER,
    NGX_STREAM_VAR_FUNC_INITCAP,
    NGX_STREAM_VAR_FUNC_TRIM,
    NGX_STREAM_VAR_FUNC_LTRIM,
    NGX_STREAM_VAR_FUNC_RTRIM,
    NGX_STREAM_VAR_FUNC_REVERSE,
    NGX_STREAM_VAR_FUNC_POSITION,
    NGX_STREAM_VAR_FUNC_REPEAT,
    NGX_STREAM_VAR_FUNC_SUBSTR,
    NGX_STREAM_VAR_FUNC_REPLACE,
    NGX_STREAM_VAR_FUNC_TR,
    NGX_STREAM_VAR_FUNC_EXTRACT_PARAM,
    NGX_STREAM_VAR_FUNC_KEEP_PARAMS,
    NGX_STREAM_VAR_FUNC_REMOVE_PARAMS,

#if (nginx_version >= 1031005 || NGX_CJSON)
    NGX_STREAM_VAR_FUNC_EXTRACT_JSON,
#endif

#if (NGX_PCRE)
    NGX_STREAM_VAR_FUNC_REGEX_CAPTURE,
    NGX_STREAM_VAR_FUNC_REGEX_SUB,
    NGX_STREAM_VAR_FUNC_REGEX_GSUB,
#endif

    NGX_STREAM_VAR_FUNC_ABS,
    NGX_STREAM_VAR_FUNC_MAX,
    NGX_STREAM_VAR_FUNC_MIN,
    NGX_STREAM_VAR_FUNC_ADD,
    NGX_STREAM_VAR_FUNC_SUB,
    NGX_STREAM_VAR_FUNC_MUL,
    NGX_STREAM_VAR_FUNC_DIV,
    NGX_STREAM_VAR_FUNC_MOD,
    NGX_STREAM_VAR_FUNC_BITWISE_AND,
    NGX_STREAM_VAR_FUNC_BITWISE_NOT,
    NGX_STREAM_VAR_FUNC_BITWISE_OR,
    NGX_STREAM_VAR_FUNC_BITWISE_XOR,
    NGX_STREAM_VAR_FUNC_LSHIFT,
    NGX_STREAM_VAR_FUNC_RSHIFT,
    NGX_STREAM_VAR_FUNC_URSHIFT,
    NGX_STREAM_VAR_FUNC_ROUND,
    NGX_STREAM_VAR_FUNC_TRUNC,
    NGX_STREAM_VAR_FUNC_FLOOR,
    NGX_STREAM_VAR_FUNC_CEIL,
    NGX_STREAM_VAR_FUNC_RAND,
    NGX_STREAM_VAR_FUNC_HEXRAND,

    NGX_STREAM_VAR_FUNC_HEX_ENCODE,
    NGX_STREAM_VAR_FUNC_HEX_DECODE,
    NGX_STREAM_VAR_FUNC_ITOHEX,
    NGX_STREAM_VAR_FUNC_HEXTOI,
    NGX_STREAM_VAR_FUNC_ESCAPE_URI,
    NGX_STREAM_VAR_FUNC_ESCAPE_ARGS,
    NGX_STREAM_VAR_FUNC_ESCAPE_URI_COMPONENT,
    NGX_STREAM_VAR_FUNC_ESCAPE_HTML,
    NGX_STREAM_VAR_FUNC_UNESCAPE_URI,
    NGX_STREAM_VAR_FUNC_BASE64_ENCODE,
    NGX_STREAM_VAR_FUNC_BASE64URL_ENCODE,
    NGX_STREAM_VAR_FUNC_BASE64_DECODE,
    NGX_STREAM_VAR_FUNC_BASE64URL_DECODE,

    NGX_STREAM_VAR_FUNC_CRC32,
    NGX_STREAM_VAR_FUNC_MD5,
    NGX_STREAM_VAR_FUNC_SHA1,

#if (NGX_OPENSSL)
    NGX_STREAM_VAR_FUNC_SHA224,
    NGX_STREAM_VAR_FUNC_SHA256,
    NGX_STREAM_VAR_FUNC_SHA384,
    NGX_STREAM_VAR_FUNC_SHA512,

    NGX_STREAM_VAR_FUNC_HMAC_MD5,
    NGX_STREAM_VAR_FUNC_HMAC_SHA1,
    NGX_STREAM_VAR_FUNC_HMAC_SHA224,
    NGX_STREAM_VAR_FUNC_HMAC_SHA256,
    NGX_STREAM_VAR_FUNC_HMAC_SHA384,
    NGX_STREAM_VAR_FUNC_HMAC_SHA512,

    NGX_STREAM_VAR_FUNC_AES_ENCRYPT,
    NGX_STREAM_VAR_FUNC_AES_DECRYPT,
    NGX_STREAM_VAR_FUNC_CHACHA20_ENCRYPT,
    NGX_STREAM_VAR_FUNC_CHACHA20_DECRYPT,

    NGX_STREAM_VAR_FUNC_RSA_ENCRYPT,
    NGX_STREAM_VAR_FUNC_RSA_DECRYPT,
    NGX_STREAM_VAR_FUNC_RSA_SIGN,
    NGX_STREAM_VAR_FUNC_RSA_VERIFY,
#endif

    NGX_STREAM_VAR_FUNC_GMT_TIME,
    NGX_STREAM_VAR_FUNC_LOCAL_TIME,
    NGX_STREAM_VAR_FUNC_UNIX_TIME,
    NGX_STREAM_VAR_FUNC_CIDR,

    NGX_STREAM_VAR_FUNC_UNKNOWN
} ngx_stream_var_func_e;


typedef struct ngx_stream_var_rule_s        ngx_stream_var_rule_t;
typedef struct ngx_stream_var_func_s        ngx_stream_var_func_t;
typedef struct ngx_stream_var_variable_s    ngx_stream_var_variable_t;
typedef struct ngx_stream_var_eval_s        ngx_stream_var_eval_t;

#if (NGX_OPENSSL)
typedef struct ngx_stream_var_crypto_ctx_s  ngx_stream_var_crypto_ctx_t;
typedef struct ngx_stream_var_rsa_conf_s    ngx_stream_var_rsa_conf_t;
#endif

#if (nginx_version >= 1031005)
typedef struct ngx_stream_var_json_node_s   ngx_stream_var_json_node_t;
#endif


typedef ngx_int_t (*ngx_stream_var_func_pt)(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);


typedef struct {
    ngx_rbtree_node_t             node;
    ngx_uint_t                    offset;
} ngx_stream_var_index_node_t;


typedef struct {
    ngx_rbtree_t                  tree;
    ngx_rbtree_node_t             sentinel;
} ngx_stream_var_index_t;


typedef struct {
    ngx_array_t                  *vars;
    ngx_stream_var_variable_t  ***indexed_vars;
    ngx_uint_t                    nindexed_vars;
    ngx_stream_var_index_t       *index;
    unsigned                      finalized:1;
} ngx_stream_var_conf_t;


struct ngx_stream_var_rule_s {
    ngx_stream_var_func_t        *func;         /* function definition */
    ngx_uint_t                    ignore_case;  /* ignore case sensitivity */
    ngx_array_t                  *args;         /* function extra args */
#if (NGX_EXPR)
    ngx_expr_when_id_t            expr_id;      /* associated expression */
#else
    ngx_stream_complex_value_t   *filter;       /* filter complex value */
    ngx_uint_t                    negative;     /* negative filter */
#endif

#if (NGX_PCRE || NGX_OPENSSL || nginx_version >= 1031005)
    union {
#if (NGX_PCRE)
        struct {
            ngx_stream_regex_t  *regex;
            ngx_uint_t           utf8;
        } re;
#endif

#if (nginx_version >= 1031005)
        struct {
            ngx_stream_var_json_node_t  *root;
            ngx_uint_t                   invalid;
        } json;
#endif

#if (NGX_OPENSSL)
        ngx_uint_t                  cipher_flags;
        ngx_stream_var_rsa_conf_t  *rsa;
#endif
    } u;
#endif
};


struct ngx_stream_var_variable_s {
    ngx_str_t                     name;         /* variable name */
    ngx_int_t                     index;        /* variable index */
    ngx_array_t                  *rules;        /* variable rules */
    ngx_uint_t                    conditional_nrules;
    ngx_uint_t                    default_rule;
};


typedef struct {
    ngx_stream_var_rule_t        *rule;
    ngx_str_t                     value;
} ngx_stream_var_random_value_t;


struct ngx_stream_var_eval_s {
    ngx_uint_t                    index;
    ngx_stream_var_eval_t        *prev;
};


typedef struct {
    ngx_stream_var_eval_t        *evaluating;
    ngx_array_t                  *random_values;

#if (NGX_OPENSSL)
    ngx_stream_var_crypto_ctx_t  *crypto_values;
#endif
} ngx_stream_var_ctx_t;


#if (nginx_version >= 1031005)

typedef struct {
    ngx_uint_t                    is_index;
    ngx_str_t                     key;
    ngx_uint_t                    index;
} ngx_stream_var_json_seg_t;


struct ngx_stream_var_json_node_s {
    ngx_stream_var_json_seg_t     seg;
    ngx_array_t                  *children;
    ngx_uint_t                    terminal;
};


typedef struct {
    ngx_uint_t                    index;
    u_char                       *start;
    ngx_stream_var_json_node_t   *node;
    ngx_uint_t                    is_array;
} ngx_stream_var_json_frame_t;


typedef struct {
    ngx_array_t                   stack;
    ngx_str_t                     current_key;
    ngx_stream_var_json_node_t   *current_node;
    ngx_stream_var_json_node_t   *root;
    ngx_str_t                     value;
    ngx_uint_t                    found;
    ngx_uint_t                    unescape;
    ngx_uint_t                    compact;
    ngx_uint_t                    ignore_case;
} ngx_stream_var_json_state_t;

#endif


#if (NGX_PCRE)

typedef struct {
    ngx_uint_t                    captures_size;

#if (NGX_PCRE2)
    pcre2_match_data             *match_data;
#endif
} ngx_stream_var_regex_exec_t;

#endif


#if (NGX_OPENSSL)

struct ngx_stream_var_rsa_conf_s {
    ngx_uint_t                    flags;
    EVP_PKEY                     *key;
    ngx_str_t                     prefix;
};


typedef struct {
    int                           padding;
    int                           salt_length;
    const EVP_MD                 *md;
    const EVP_MD                 *mgf1_md;
    ngx_uint_t                    signing;
    ngx_uint_t                    private_key;
    ngx_uint_t                    cache;
    ngx_uint_t                    verify;
} ngx_stream_var_rsa_options_t;


struct ngx_stream_var_crypto_ctx_s {
    ngx_rbtree_t                  tree;
    ngx_rbtree_node_t             sentinel;
};


typedef struct {
    ngx_str_t                     name;
    ngx_uint_t                    key_len;
    ngx_uint_t                    iv_len;
    ngx_uint_t                    tag_len;
    ngx_uint_t                    padding;
} ngx_stream_var_cipher_t;


typedef struct {
    ngx_stream_var_cipher_t      *cipher;
    ngx_uint_t                    encrypt;
    ngx_uint_t                    packed;
    ngx_uint_t                    padding;
} ngx_stream_var_cipher_options_t;


typedef struct {
    ngx_rbtree_node_t             node;
    ngx_stream_var_rule_t        *rule;
    ngx_uint_t                    nargs;
    ngx_str_t                     args[NGX_STREAM_VAR_CRYPTO_ARGS];
    ngx_str_t                     value;
} ngx_stream_var_crypto_value_t;

#endif


struct ngx_stream_var_func_s {
    ngx_str_t                     name;         /* function name */
    ngx_stream_var_func_pt        handler;      /* function handler */
    ngx_stream_var_func_e         type;         /* function type */
    ngx_uint_t                    min_args;     /* min number of arguments */
    ngx_uint_t                    max_args;     /* max number of arguments */
};


static void *ngx_stream_var_create_conf(ngx_conf_t *cf);
static char *ngx_stream_var_merge_conf(ngx_conf_t *cf, void *parent,
    void *child);
static void ngx_stream_var_finalize_variable(ngx_stream_var_variable_t *var);
static ngx_int_t ngx_stream_var_finalize_conf(ngx_conf_t *cf,
    ngx_stream_var_conf_t *conf, ngx_stream_var_conf_t *parent);

static char *ngx_stream_var(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_stream_var_parser(ngx_conf_t *cf,
    ngx_stream_var_func_t *func, ngx_stream_var_rule_t *rule);
static ngx_stream_var_variable_t *ngx_stream_var_add_variable(ngx_conf_t *cf,
    ngx_stream_var_conf_t *vcf, ngx_str_t *name);
static ngx_int_t ngx_stream_var_compile_value(ngx_conf_t *cf,
    ngx_str_t *value, ngx_stream_complex_value_t *cv);
static ngx_int_t ngx_stream_var_compile_args(ngx_conf_t *cf,
    ngx_stream_var_rule_t *rule, ngx_str_t *value, ngx_uint_t nargs);

#if (NGX_PCRE)
static ngx_int_t ngx_stream_var_compile_regex(ngx_conf_t *cf,
    ngx_stream_var_rule_t *rule, ngx_str_t *value);
#endif

#if (NGX_OPENSSL)
static ngx_int_t ngx_stream_var_compile_cipher(ngx_conf_t *cf,
    ngx_stream_var_rule_t *rule, ngx_str_t *value, ngx_uint_t nargs);
static ngx_int_t ngx_stream_var_compile_rsa(ngx_conf_t *cf,
    ngx_stream_var_rule_t *rule, ngx_str_t *value, ngx_uint_t nargs);
#endif

static ngx_stream_var_ctx_t *ngx_stream_var_get_ctx(ngx_stream_session_t *s);
static ngx_int_t ngx_stream_var_get_cached_random(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_cache_random(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);

#if (NGX_OPENSSL)
static ngx_int_t ngx_stream_var_crypto_compare(
    ngx_stream_var_crypto_value_t *a, ngx_stream_var_crypto_value_t *b);
static void ngx_stream_var_crypto_insert(ngx_rbtree_node_t *temp,
    ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel);
static ngx_stream_var_crypto_value_t *ngx_stream_var_crypto_lookup(
    ngx_stream_var_crypto_ctx_t *index, ngx_stream_var_crypto_value_t *value);
static void ngx_stream_var_crypto_cleanup(void *data);
static ngx_stream_var_crypto_ctx_t *ngx_stream_var_crypto_get_cache(
    ngx_stream_session_t *s);
static void ngx_stream_var_crypto_hash(ngx_stream_var_crypto_value_t *value);
static ngx_int_t ngx_stream_var_crypto_store(ngx_pool_t *pool,
    ngx_stream_var_crypto_ctx_t *cache, ngx_stream_var_crypto_value_t *value);
#endif

static ngx_int_t ngx_stream_var_select_rule(ngx_stream_session_t *s,
    ngx_stream_var_variable_t *var, ngx_stream_var_rule_t **rule);
static ngx_int_t ngx_stream_var_variable_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, uintptr_t data);

#if (NGX_PCRE)
static ngx_int_t ngx_stream_var_helper_regex_init(ngx_stream_session_t *s,
    ngx_stream_var_regex_exec_t *ctx);
static ngx_int_t ngx_stream_var_helper_regex_exec(ngx_stream_session_t *s,
    ngx_stream_regex_t *re, ngx_str_t *str, size_t start_offset,
    ngx_stream_var_regex_exec_t *ctx);
static void ngx_stream_var_helper_regex_cleanup(
    ngx_stream_var_regex_exec_t *ctx);
static ngx_int_t ngx_stream_var_helper_add_part(ngx_array_t *parts,
    u_char *data, size_t len, size_t *total);
#endif

static ngx_int_t ngx_stream_var_helper_check_str_is_num(ngx_str_t val);
static ngx_int_t ngx_stream_var_helper_auto_atoi(ngx_str_t val,
    ngx_int_t *int_val);
static ngx_int_t ngx_stream_var_helper_auto_atofp(ngx_str_t val1,
    ngx_str_t val2, ngx_int_t *int_val1, ngx_int_t *int_val2);

#if (nginx_version >= 1031003)
static uint64_t ngx_stream_var_helper_random64(void);
#endif

static u_char *ngx_stream_var_helper_strlstrn(u_char *s1, u_char *last,
    u_char *s2, size_t n);

#if (NGX_OPENSSL)
static ngx_int_t ngx_stream_var_crypto_equal(ngx_str_t *value,
    const char *text);
static ngx_int_t ngx_stream_var_cipher_options(ngx_str_t *values,
    ngx_uint_t flags, ngx_uint_t known, ngx_stream_var_func_e type,
    ngx_stream_var_cipher_options_t *options, char **err);
static const EVP_MD *ngx_stream_var_rsa_digest(ngx_str_t *name);
static ngx_int_t ngx_stream_var_rsa_options(ngx_str_t *values,
    ngx_uint_t flags, ngx_uint_t known, ngx_stream_var_func_e type,
    ngx_stream_var_rsa_options_t *options, char **err);
static int ngx_stream_var_rsa_password(char *buf, int size, int rwflag,
    void *data);
static EVP_PKEY *ngx_stream_var_rsa_load_key(ngx_pool_t *pool,
    ngx_str_t *prefix, ngx_str_t *source, ngx_str_t *password,
    ngx_uint_t private_key);
static void ngx_stream_var_rsa_free_key(void *data);
#endif

static ngx_int_t ngx_stream_var_set_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_len_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_file_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_case_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_initcap_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_trim_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_reverse_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_position_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_repeat_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_substr_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_replace_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_tr_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_extract_param_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_params_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);

#if (nginx_version >= 1031005 || NGX_CJSON)
static ngx_int_t ngx_stream_var_extract_json_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
#endif

#if (nginx_version >= 1031005)
static ngx_int_t ngx_stream_var_json_parse_path(ngx_pool_t *pool,
    ngx_stream_var_json_node_t *root, ngx_str_t *path);
static ngx_stream_var_json_node_t *ngx_stream_var_json_child(ngx_pool_t *pool,
    ngx_stream_var_json_node_t *parent, ngx_stream_var_json_seg_t *seg);
static ngx_int_t ngx_stream_var_json_handler(ngx_json_ctx_t *ctx,
    ngx_json_event_e event, ngx_str_t *token);
static void ngx_stream_var_json_inc_index(ngx_stream_var_json_state_t *state);
static ngx_stream_var_json_node_t *ngx_stream_var_json_lookup_key(
    ngx_stream_var_json_state_t *state, ngx_stream_var_json_node_t *parent,
    ngx_str_t *key);
static ngx_stream_var_json_node_t *ngx_stream_var_json_lookup_index(
    ngx_stream_var_json_node_t *parent, ngx_uint_t index);
static void ngx_stream_var_json_store(ngx_stream_var_json_state_t *state,
    ngx_str_t *value, ngx_uint_t unescape, ngx_uint_t compact);
static ngx_int_t ngx_stream_var_json_push(ngx_stream_var_json_state_t *state,
    ngx_json_event_e event, u_char *start, ngx_stream_var_json_node_t *node);
static u_char *ngx_stream_var_json_compact(u_char *dst, ngx_str_t *src);
#elif (NGX_CJSON)
static ngx_int_t ngx_stream_var_json_path(ngx_pool_t *pool, cJSON **current,
    ngx_str_t *path, ngx_uint_t ignore_case);
static ngx_int_t ngx_stream_var_json_object_item(ngx_pool_t *pool,
    cJSON **current, u_char *data, size_t len, ngx_uint_t quoted,
    ngx_uint_t ignore_case);
#endif

#if (NGX_PCRE)
static ngx_int_t ngx_stream_var_regex_capture_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_regex_sub_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_regex_gsub_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
#endif

static ngx_int_t ngx_stream_var_abs_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_minmax_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_arith_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_bitwise_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_bitwise_not_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_shift_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_round_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_rand_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_hexrand_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);

static ngx_int_t ngx_stream_var_hex_encode_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_hex_decode_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_itohex_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_hextoi_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_escape_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_unescape_uri_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_base64_encode_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_base64_decode_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);

static ngx_int_t ngx_stream_var_crc32_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_md5_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_sha1_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);

#if (NGX_OPENSSL)
static ngx_int_t ngx_stream_var_sha_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_hmac_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_cipher_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_rsa_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
#endif

static ngx_int_t ngx_stream_var_gmt_time_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_local_time_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);
static ngx_int_t ngx_stream_var_unix_time_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);

static ngx_int_t ngx_stream_var_get_time(time_t ts, ngx_uint_t local,
    struct tm *tm);

static ngx_int_t ngx_stream_var_cidr_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule);


static ngx_stream_var_func_t  ngx_stream_var_funcs[] = {
    { ngx_string("set"),
      ngx_stream_var_set_handler,
      NGX_STREAM_VAR_FUNC_SET,
      1, 1 },

    { ngx_string("len"),
      ngx_stream_var_len_handler,
      NGX_STREAM_VAR_FUNC_LEN,
      1, 1 },

    { ngx_string("file"),
      ngx_stream_var_file_handler,
      NGX_STREAM_VAR_FUNC_FILE,
      1, 1 },

    { ngx_string("upper"),
      ngx_stream_var_case_handler,
      NGX_STREAM_VAR_FUNC_UPPER,
      1, 1 },

    { ngx_string("lower"),
      ngx_stream_var_case_handler,
      NGX_STREAM_VAR_FUNC_LOWER,
      1, 1 },

    { ngx_string("initcap"),
      ngx_stream_var_initcap_handler,
      NGX_STREAM_VAR_FUNC_INITCAP,
      1, 1 },

    { ngx_string("trim"),
      ngx_stream_var_trim_handler,
      NGX_STREAM_VAR_FUNC_TRIM,
      1, 2 },

    { ngx_string("ltrim"),
      ngx_stream_var_trim_handler,
      NGX_STREAM_VAR_FUNC_LTRIM,
      1, 2 },

    { ngx_string("rtrim"),
      ngx_stream_var_trim_handler,
      NGX_STREAM_VAR_FUNC_RTRIM,
      1, 2 },

    { ngx_string("reverse"),
      ngx_stream_var_reverse_handler,
      NGX_STREAM_VAR_FUNC_REVERSE,
      1, 1 },

    { ngx_string("position"),
      ngx_stream_var_position_handler,
      NGX_STREAM_VAR_FUNC_POSITION,
      2, 2 },

    { ngx_string("repeat"),
      ngx_stream_var_repeat_handler,
      NGX_STREAM_VAR_FUNC_REPEAT,
      2, 2 },

    { ngx_string("substr"),
      ngx_stream_var_substr_handler,
      NGX_STREAM_VAR_FUNC_SUBSTR,
      2, 3 },

    { ngx_string("replace"),
      ngx_stream_var_replace_handler,
      NGX_STREAM_VAR_FUNC_REPLACE,
      3, 3 },

    { ngx_string("tr"),
      ngx_stream_var_tr_handler,
      NGX_STREAM_VAR_FUNC_TR,
      3, 3 },

    { ngx_string("extract_param"),
      ngx_stream_var_extract_param_handler,
      NGX_STREAM_VAR_FUNC_EXTRACT_PARAM,
      4, 4 },

    { ngx_string("keep_params"),
      ngx_stream_var_params_handler,
      NGX_STREAM_VAR_FUNC_KEEP_PARAMS,
      4, NGX_STREAM_VAR_MAX_ARGS },

    { ngx_string("remove_params"),
      ngx_stream_var_params_handler,
      NGX_STREAM_VAR_FUNC_REMOVE_PARAMS,
      4, NGX_STREAM_VAR_MAX_ARGS },

#if (nginx_version >= 1031005 || NGX_CJSON)
    { ngx_string("extract_json"),
      ngx_stream_var_extract_json_handler,
      NGX_STREAM_VAR_FUNC_EXTRACT_JSON,
      2, 2 },
#endif

#if (NGX_PCRE)
    { ngx_string("regex_capture"),
      ngx_stream_var_regex_capture_handler,
      NGX_STREAM_VAR_FUNC_REGEX_CAPTURE,
      3, 3 },

    { ngx_string("regex_sub"),
      ngx_stream_var_regex_sub_handler,
      NGX_STREAM_VAR_FUNC_REGEX_SUB,
      3, 3 },

    { ngx_string("regex_gsub"),
      ngx_stream_var_regex_gsub_handler,
      NGX_STREAM_VAR_FUNC_REGEX_GSUB,
      3, 3 },
#endif

    { ngx_string("abs"),
      ngx_stream_var_abs_handler,
      NGX_STREAM_VAR_FUNC_ABS,
      1, 1 },

    { ngx_string("max"),
      ngx_stream_var_minmax_handler,
      NGX_STREAM_VAR_FUNC_MAX,
      2, 2 },

    { ngx_string("min"),
      ngx_stream_var_minmax_handler,
      NGX_STREAM_VAR_FUNC_MIN,
      2, 2 },

    { ngx_string("add"),
      ngx_stream_var_arith_handler,
      NGX_STREAM_VAR_FUNC_ADD,
      2, 2 },

    { ngx_string("sub"),
      ngx_stream_var_arith_handler,
      NGX_STREAM_VAR_FUNC_SUB,
      2, 2 },

    { ngx_string("mul"),
      ngx_stream_var_arith_handler,
      NGX_STREAM_VAR_FUNC_MUL,
      2, 2 },

    { ngx_string("div"),
      ngx_stream_var_arith_handler,
      NGX_STREAM_VAR_FUNC_DIV,
      2, 2 },

    { ngx_string("mod"),
      ngx_stream_var_arith_handler,
      NGX_STREAM_VAR_FUNC_MOD,
      2, 2 },

    { ngx_string("bitwise_and"),
      ngx_stream_var_bitwise_handler,
      NGX_STREAM_VAR_FUNC_BITWISE_AND,
      2, 2 },

    { ngx_string("bitwise_not"),
      ngx_stream_var_bitwise_not_handler,
      NGX_STREAM_VAR_FUNC_BITWISE_NOT,
      1, 1 },

    { ngx_string("bitwise_or"),
      ngx_stream_var_bitwise_handler,
      NGX_STREAM_VAR_FUNC_BITWISE_OR,
      2, 2 },

    { ngx_string("bitwise_xor"),
      ngx_stream_var_bitwise_handler,
      NGX_STREAM_VAR_FUNC_BITWISE_XOR,
      2, 2 },

    { ngx_string("lshift"),
      ngx_stream_var_shift_handler,
      NGX_STREAM_VAR_FUNC_LSHIFT,
      2, 2 },

    { ngx_string("rshift"),
      ngx_stream_var_shift_handler,
      NGX_STREAM_VAR_FUNC_RSHIFT,
      2, 2 },

    { ngx_string("urshift"),
      ngx_stream_var_shift_handler,
      NGX_STREAM_VAR_FUNC_URSHIFT,
      2, 2 },

    { ngx_string("round"),
      ngx_stream_var_round_handler,
      NGX_STREAM_VAR_FUNC_ROUND,
      2, 2 },

    { ngx_string("trunc"),
      ngx_stream_var_round_handler,
      NGX_STREAM_VAR_FUNC_TRUNC,
      1, 1 },

    { ngx_string("floor"),
      ngx_stream_var_round_handler,
      NGX_STREAM_VAR_FUNC_FLOOR,
      1, 1 },

    { ngx_string("ceil"),
      ngx_stream_var_round_handler,
      NGX_STREAM_VAR_FUNC_CEIL,
      1, 1 },

    { ngx_string("rand"),
      ngx_stream_var_rand_handler,
      NGX_STREAM_VAR_FUNC_RAND,
      NGX_STREAM_VAR_NO_ARGS, 2 },

    { ngx_string("hexrand"),
      ngx_stream_var_hexrand_handler,
      NGX_STREAM_VAR_FUNC_HEXRAND,
      NGX_STREAM_VAR_NO_ARGS, 1 },

    { ngx_string("hex_encode"),
      ngx_stream_var_hex_encode_handler,
      NGX_STREAM_VAR_FUNC_HEX_ENCODE,
      1, 1 },

    { ngx_string("hex_decode"),
      ngx_stream_var_hex_decode_handler,
      NGX_STREAM_VAR_FUNC_HEX_DECODE,
      1, 1 },

    { ngx_string("itohex"),
      ngx_stream_var_itohex_handler,
      NGX_STREAM_VAR_FUNC_ITOHEX,
      1, 1 },

    { ngx_string("hextoi"),
      ngx_stream_var_hextoi_handler,
      NGX_STREAM_VAR_FUNC_HEXTOI,
      1, 1 },

    { ngx_string("escape_uri"),
      ngx_stream_var_escape_handler,
      NGX_STREAM_VAR_FUNC_ESCAPE_URI,
      1, 1 },

    { ngx_string("escape_args"),
      ngx_stream_var_escape_handler,
      NGX_STREAM_VAR_FUNC_ESCAPE_ARGS,
      1, 1 },

    { ngx_string("escape_uri_component"),
      ngx_stream_var_escape_handler,
      NGX_STREAM_VAR_FUNC_ESCAPE_URI_COMPONENT,
      1, 1 },

    { ngx_string("escape_html"),
      ngx_stream_var_escape_handler,
      NGX_STREAM_VAR_FUNC_ESCAPE_HTML,
      1, 1 },

    { ngx_string("unescape_uri"),
      ngx_stream_var_unescape_uri_handler,
      NGX_STREAM_VAR_FUNC_UNESCAPE_URI,
      1, 1 },

    { ngx_string("base64_encode"),
      ngx_stream_var_base64_encode_handler,
      NGX_STREAM_VAR_FUNC_BASE64_ENCODE,
      1, 1 },

    { ngx_string("base64url_encode"),
      ngx_stream_var_base64_encode_handler,
      NGX_STREAM_VAR_FUNC_BASE64URL_ENCODE,
      1, 1 },

    { ngx_string("base64_decode"),
      ngx_stream_var_base64_decode_handler,
      NGX_STREAM_VAR_FUNC_BASE64_DECODE,
      1, 1 },

    { ngx_string("base64url_decode"),
      ngx_stream_var_base64_decode_handler,
      NGX_STREAM_VAR_FUNC_BASE64URL_DECODE,
      1, 1 },

    { ngx_string("crc32"),
      ngx_stream_var_crc32_handler,
      NGX_STREAM_VAR_FUNC_CRC32,
      1, 1 },

    { ngx_string("md5"),
      ngx_stream_var_md5_handler,
      NGX_STREAM_VAR_FUNC_MD5,
      1, 1 },

    { ngx_string("sha1"),
      ngx_stream_var_sha1_handler,
      NGX_STREAM_VAR_FUNC_SHA1,
      1, 1 },

#if (NGX_OPENSSL)
    { ngx_string("sha224"),
      ngx_stream_var_sha_handler,
      NGX_STREAM_VAR_FUNC_SHA224,
      1, 1 },

    { ngx_string("sha256"),
      ngx_stream_var_sha_handler,
      NGX_STREAM_VAR_FUNC_SHA256,
      1, 1 },

    { ngx_string("sha384"),
      ngx_stream_var_sha_handler,
      NGX_STREAM_VAR_FUNC_SHA384,
      1, 1 },

    { ngx_string("sha512"),
      ngx_stream_var_sha_handler,
      NGX_STREAM_VAR_FUNC_SHA512,
      1, 1 },

    { ngx_string("hmac_md5"),
      ngx_stream_var_hmac_handler,
      NGX_STREAM_VAR_FUNC_HMAC_MD5,
      2, 2 },

    { ngx_string("hmac_sha1"),
      ngx_stream_var_hmac_handler,
      NGX_STREAM_VAR_FUNC_HMAC_SHA1,
      2, 2 },

    { ngx_string("hmac_sha224"),
      ngx_stream_var_hmac_handler,
      NGX_STREAM_VAR_FUNC_HMAC_SHA224,
      2, 2 },

    { ngx_string("hmac_sha256"),
      ngx_stream_var_hmac_handler,
      NGX_STREAM_VAR_FUNC_HMAC_SHA256,
      2, 2 },

    { ngx_string("hmac_sha384"),
      ngx_stream_var_hmac_handler,
      NGX_STREAM_VAR_FUNC_HMAC_SHA384,
      2, 2 },

    { ngx_string("hmac_sha512"),
      ngx_stream_var_hmac_handler,
      NGX_STREAM_VAR_FUNC_HMAC_SHA512,
      2, 2 },

    { ngx_string("aes_encrypt"),
      ngx_stream_var_cipher_handler,
      NGX_STREAM_VAR_FUNC_AES_ENCRYPT,
      2, 7 },

    { ngx_string("aes_decrypt"),
      ngx_stream_var_cipher_handler,
      NGX_STREAM_VAR_FUNC_AES_DECRYPT,
      2, 7 },

    { ngx_string("chacha20_encrypt"),
      ngx_stream_var_cipher_handler,
      NGX_STREAM_VAR_FUNC_CHACHA20_ENCRYPT,
      2, 5 },

    { ngx_string("chacha20_decrypt"),
      ngx_stream_var_cipher_handler,
      NGX_STREAM_VAR_FUNC_CHACHA20_DECRYPT,
      2, 5 },

    { ngx_string("rsa_encrypt"),
      ngx_stream_var_rsa_handler,
      NGX_STREAM_VAR_FUNC_RSA_ENCRYPT,
      2, 7 },

    { ngx_string("rsa_decrypt"),
      ngx_stream_var_rsa_handler,
      NGX_STREAM_VAR_FUNC_RSA_DECRYPT,
      2, 7 },

    { ngx_string("rsa_sign"),
      ngx_stream_var_rsa_handler,
      NGX_STREAM_VAR_FUNC_RSA_SIGN,
      2, 7 },

    { ngx_string("rsa_verify"),
      ngx_stream_var_rsa_handler,
      NGX_STREAM_VAR_FUNC_RSA_VERIFY,
      3, 7 },
#endif

    { ngx_string("gmt_time"),
      ngx_stream_var_gmt_time_handler,
      NGX_STREAM_VAR_FUNC_GMT_TIME,
      1, 2 },

    { ngx_string("local_time"),
      ngx_stream_var_local_time_handler,
      NGX_STREAM_VAR_FUNC_LOCAL_TIME,
      1, 2 },

    { ngx_string("unix_time"),
      ngx_stream_var_unix_time_handler,
      NGX_STREAM_VAR_FUNC_UNIX_TIME,
      NGX_STREAM_VAR_NO_ARGS, 3 },

    { ngx_string("cidr"),
      ngx_stream_var_cidr_handler,
      NGX_STREAM_VAR_FUNC_CIDR,
      2, 3 },

    { ngx_null_string,
      NULL,
      NGX_STREAM_VAR_FUNC_UNKNOWN,
      NGX_STREAM_VAR_NO_ARGS, NGX_STREAM_VAR_NO_ARGS }
};


#if (NGX_OPENSSL)

static ngx_stream_var_cipher_t  ngx_stream_var_aes_ciphers[] = {

    { ngx_string("aes-128-gcm"),
      16, 12, 16, 0 },
    { ngx_string("aes-128-cbc"),
      16, 16, 0, 1 },
    { ngx_string("aes-128-ctr"),
      16, 16, 0, 0 },
    { ngx_string("aes-128-cfb"),
      16, 16, 0, 0 },
    { ngx_string("aes-128-ofb"),
      16, 16, 0, 0 },
    { ngx_string("aes-128-ecb"),
      16, 0, 0, 1 },
    { ngx_string("aes-192-gcm"),
      24, 12, 16, 0 },
    { ngx_string("aes-192-cbc"),
      24, 16, 0, 1 },
    { ngx_string("aes-192-ctr"),
      24, 16, 0, 0 },
    { ngx_string("aes-192-cfb"),
      24, 16, 0, 0 },
    { ngx_string("aes-192-ofb"),
      24, 16, 0, 0 },
    { ngx_string("aes-192-ecb"),
      24, 0, 0, 1 },
    { ngx_string("aes-256-gcm"),
      32, 12, 16, 0 },
    { ngx_string("aes-256-cbc"),
      32, 16, 0, 1 },
    { ngx_string("aes-256-ctr"),
      32, 16, 0, 0 },
    { ngx_string("aes-256-cfb"),
      32, 16, 0, 0 },
    { ngx_string("aes-256-ofb"),
      32, 16, 0, 0 },
    { ngx_string("aes-256-ecb"),
      32, 0, 0, 1 },
    { ngx_null_string, 0, 0, 0, 0 }
};


static ngx_stream_var_cipher_t  ngx_stream_var_chacha20_cipher = {
    ngx_string("chacha20-poly1305"), 32, 12, 16, 0
};


static ngx_str_t  ngx_stream_var_cipher_parameters[] = {
    ngx_null_string,
    ngx_null_string,
    ngx_string("cipher="),
    ngx_string("iv="),
    ngx_string("aad="),
    ngx_string("padding="),
    ngx_string("format="),
};


static ngx_str_t  ngx_stream_var_rsa_parameters[] = {
    ngx_null_string,
    ngx_null_string,
    ngx_null_string,
    ngx_string("padding="),
    ngx_string("hash="),
    ngx_string("mgf1_hash="),
    ngx_string("label="),
    ngx_string("salt_length="),
    ngx_string("password="),
};

#endif


static ngx_command_t  ngx_stream_var_commands[] = {

    { ngx_string("var"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF
#if (NGX_EXPR)
                           |NGX_STREAM_MAIN_WHEN_CONF
                           |NGX_STREAM_SRV_WHEN_CONF
#endif
                           |NGX_CONF_2MORE,
      ngx_stream_var,
      NGX_STREAM_SRV_CONF_OFFSET,
      0,
      NULL },

      ngx_null_command
};


static ngx_stream_module_t  ngx_stream_var_module_ctx = {
    NULL,                                 /* preconfiguration */
    NULL,                                 /* postconfiguration */

    NULL,                                 /* create main configuration */
    NULL,                                 /* init main configuration */

    ngx_stream_var_create_conf,           /* create server configuration */
    ngx_stream_var_merge_conf             /* merge server configuration */
};


ngx_module_t  ngx_stream_var_module = {
    NGX_MODULE_V1,
    &ngx_stream_var_module_ctx,           /* module context */
    ngx_stream_var_commands,              /* module directives */
    NGX_STREAM_MODULE,                    /* module type */
    NULL,                                 /* init master */
    NULL,                                 /* init module */
    NULL,                                 /* init process */
    NULL,                                 /* init thread */
    NULL,                                 /* exit thread */
    NULL,                                 /* exit process */
    NULL,                                 /* exit master */
    NGX_MODULE_V1_PADDING
};


static void *
ngx_stream_var_create_conf(ngx_conf_t *cf)
{
    ngx_stream_var_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_stream_var_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->vars = NULL;

    return conf;
}


static char *
ngx_stream_var_merge_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_stream_var_conf_t  *prev = parent;
    ngx_stream_var_conf_t  *conf = child;

    if (ngx_stream_var_finalize_conf(cf, prev, NULL) != NGX_OK
        || ngx_stream_var_finalize_conf(cf, conf, prev) != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static void
ngx_stream_var_finalize_variable(ngx_stream_var_variable_t *var)
{
    ngx_uint_t              i;
    ngx_stream_var_rule_t  *rules;

    var->conditional_nrules = var->rules->nelts;
    var->default_rule = NGX_STREAM_VAR_NO_RULE;
    rules = var->rules->elts;

    for (i = 0; i < var->rules->nelts; i++) {

#if (NGX_EXPR)
        if (rules[i].expr_id != NGX_EXPR_NO_WHEN_ID) {
            continue;
        }
#else
        if (rules[i].filter != NULL) {
            continue;
        }
#endif

        var->conditional_nrules = i;
        var->default_rule = i;
        var->rules->nelts = i + 1;
        break;
    }
}


static ngx_int_t
ngx_stream_var_finalize_conf(ngx_conf_t *cf, ngx_stream_var_conf_t *conf,
    ngx_stream_var_conf_t *parent)
{
    size_t                        size;
    ngx_uint_t                    i, n, page, slot, npages, parent_npages;
    ngx_stream_var_rule_t        *rule;
    ngx_stream_var_variable_t    *vars, *prev, **inherited;
    ngx_stream_core_main_conf_t  *cmcf;

    if (conf->finalized) {
        return NGX_OK;
    }

    if (conf->vars == NULL) {
        if (parent != NULL) {
            conf->indexed_vars = parent->indexed_vars;
            conf->nindexed_vars = parent->nindexed_vars;
        }

        conf->finalized = 1;
        return NGX_OK;
    }

    cmcf = ngx_stream_conf_get_module_main_conf(cf, ngx_stream_core_module);
    n = cmcf->variables.nelts;
    npages = (n + NGX_STREAM_VAR_PAGE_SIZE - 1) / NGX_STREAM_VAR_PAGE_SIZE;

    size = npages * sizeof(ngx_stream_var_variable_t **);
    conf->indexed_vars = ngx_pcalloc(cf->pool, size);
    if (conf->indexed_vars == NULL) {
        return NGX_ERROR;
    }

    parent_npages = 0;

    if (parent != NULL && parent->nindexed_vars != 0) {
        parent_npages = (parent->nindexed_vars + NGX_STREAM_VAR_PAGE_SIZE - 1)
                       / NGX_STREAM_VAR_PAGE_SIZE;

        ngx_memcpy(conf->indexed_vars, parent->indexed_vars,
                   parent_npages * sizeof(ngx_stream_var_variable_t **));
    }

    size = NGX_STREAM_VAR_PAGE_SIZE * sizeof(ngx_stream_var_variable_t *);

    conf->nindexed_vars = n;
    vars = conf->vars->elts;

    for (i = 0; i < conf->vars->nelts; i++) {
        if (vars[i].index < 0 || (ngx_uint_t) vars[i].index >= n) {
            return NGX_ERROR;
        }

        page = vars[i].index / NGX_STREAM_VAR_PAGE_SIZE;
        slot = vars[i].index % NGX_STREAM_VAR_PAGE_SIZE;
        inherited = NULL;

        if (page < parent_npages) {
            inherited = parent->indexed_vars[page];
        }

        ngx_stream_var_finalize_variable(&vars[i]);

        prev = inherited != NULL ? inherited[slot] : NULL;

        if (prev != NULL && vars[i].default_rule == NGX_STREAM_VAR_NO_RULE) {
            rule = ngx_array_push_n(vars[i].rules, prev->rules->nelts);
            if (rule == NULL) {
                return NGX_ERROR;
            }

            ngx_memcpy(rule, prev->rules->elts,
                       prev->rules->nelts * sizeof(ngx_stream_var_rule_t));

            ngx_stream_var_finalize_variable(&vars[i]);
        }

        if (conf->indexed_vars[page] == inherited) {
            conf->indexed_vars[page] = ngx_pcalloc(cf->pool, size);
            if (conf->indexed_vars[page] == NULL) {
                return NGX_ERROR;
            }

            if (inherited != NULL) {
                ngx_memcpy(conf->indexed_vars[page], inherited, size);
            }
        }

        conf->indexed_vars[page][slot] = &vars[i];
    }

    conf->index = NULL;
    conf->finalized = 1;

    return NGX_OK;
}


static char *
ngx_stream_var(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_stream_var_conf_t  *vcf = conf;

    ngx_str_t                  *value;
    ngx_stream_var_func_t      *func;
    ngx_stream_var_rule_t       parsed_rule, *rule;
    ngx_stream_var_variable_t  *var;

    value = cf->args->elts;

    if (value[1].len == 0 || value[1].data[0] != '$') {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "var: invalid variable name \"%V\"",
                           &value[1]);
        return NGX_CONF_ERROR;
    }

    ngx_strlow(value[1].data, value[1].data, value[1].len);
    value[1].len--;
    value[1].data++;

    ngx_strlow(value[2].data, value[2].data, value[2].len);

    for (func = ngx_stream_var_funcs; func->name.len > 0; func++) {
        if (value[2].len == func->name.len
            && ngx_strncmp(value[2].data,
                           func->name.data, value[2].len) == 0)
        {
            break;
        }
    }

    if (func->name.len == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "var: unsupported function \"%V\"",
                           &value[2]);
        return NGX_CONF_ERROR;
    }

    if (ngx_stream_var_parser(cf, func, &parsed_rule) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    var = ngx_stream_var_add_variable(cf, vcf, &value[1]);
    if (var == NULL) {
        return NGX_CONF_ERROR;
    }

    rule = ngx_array_push(var->rules);
    if (rule == NULL) {
        return NGX_CONF_ERROR;
    }

    *rule = parsed_rule;

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_stream_var_parser(ngx_conf_t *cf, ngx_stream_var_func_t *func,
    ngx_stream_var_rule_t *rule)
{
    ngx_str_t                   *value;
    ngx_uint_t                   first, last, nargs;

#if !(NGX_EXPR)
    ngx_str_t                    filter_value;
    ngx_uint_t                   negative;
    ngx_stream_complex_value_t  *filter;
#endif

    value = cf->args->elts;
    last = cf->args->nelts - 1;

#if (NGX_EXPR)

    if (cf->args->nelts > 3
        && ((value[last].len >= 3
             && ngx_strncmp(value[last].data, "if=", 3) == 0)
            || (value[last].len >= 4
                && ngx_strncmp(value[last].data, "if!=", 4) == 0)))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\"", &value[last]);
        return NGX_ERROR;
    }

    nargs = cf->args->nelts - 3;

#else

    filter = NULL;
    negative = 0;

    if (cf->args->nelts > 3
        && ((value[last].len >= 3
             && ngx_strncmp(value[last].data, "if=", 3) == 0)
            || (value[last].len >= 4
                && ngx_strncmp(value[last].data, "if!=", 4) == 0)))
    {
        if (value[last].data[2] == '=') {
            filter_value.len = value[last].len - 3;
            filter_value.data = value[last].data + 3;

        } else {
            filter_value.len = value[last].len - 4;
            filter_value.data = value[last].data + 4;
            negative = 1;
        }

        filter = ngx_palloc(cf->pool, sizeof(ngx_stream_complex_value_t));
        if (filter == NULL) {
            return NGX_ERROR;
        }

        if (ngx_stream_var_compile_value(cf, &filter_value, filter)
            != NGX_OK)
        {
            return NGX_ERROR;
        }

        nargs = cf->args->nelts - 4;
        last--;

    } else {
        nargs = cf->args->nelts - 3;
    }

#endif

    first = 3;

    ngx_memzero(rule, sizeof(ngx_stream_var_rule_t));

    rule->func = func;

    if (first <= last && value[first].len == 2
        && value[first].data[0] == '-' && value[first].data[1] == 'i')
    {
        rule->ignore_case = 1;
        nargs--;
        first++;
    }

    if (nargs < func->min_args || nargs > func->max_args) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "var: invalid number of arguments "
                           "for function \"%V\"", &func->name);
        return NGX_ERROR;
    }

#if (NGX_EXPR)
    rule->expr_id = ngx_expr_get_associated_when_id(cf);
#else
    rule->filter = filter;
    rule->negative = negative;
#endif

#if (NGX_PCRE)

    if (func->type == NGX_STREAM_VAR_FUNC_REGEX_CAPTURE
        || func->type == NGX_STREAM_VAR_FUNC_REGEX_SUB
        || func->type == NGX_STREAM_VAR_FUNC_REGEX_GSUB)
    {
        return ngx_stream_var_compile_regex(cf, rule, &value[first]);
    }

#endif

    if (func->type == NGX_STREAM_VAR_FUNC_TR) {
        if (rule->ignore_case) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "var tr does not support \"-i\"");
            return NGX_ERROR;
        }

        if (ngx_stream_script_variables_count(&value[first + 1]) == 0
            && ngx_stream_script_variables_count(&value[first + 2]) == 0
            && value[first + 1].len != value[first + 2].len)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "var tr character sets must have equal lengths");
            return NGX_ERROR;
        }
    }

#if (NGX_OPENSSL)
    if (func->type == NGX_STREAM_VAR_FUNC_RSA_ENCRYPT
        || func->type == NGX_STREAM_VAR_FUNC_RSA_DECRYPT
        || func->type == NGX_STREAM_VAR_FUNC_RSA_SIGN
        || func->type == NGX_STREAM_VAR_FUNC_RSA_VERIFY)
    {
        return ngx_stream_var_compile_rsa(cf, rule, &value[first], nargs);
    }

    if (func->type == NGX_STREAM_VAR_FUNC_AES_ENCRYPT
        || func->type == NGX_STREAM_VAR_FUNC_AES_DECRYPT
        || func->type == NGX_STREAM_VAR_FUNC_CHACHA20_ENCRYPT
        || func->type == NGX_STREAM_VAR_FUNC_CHACHA20_DECRYPT)
    {
        return ngx_stream_var_compile_cipher(cf, rule, &value[first], nargs);
    }
#endif

    return ngx_stream_var_compile_args(cf, rule, &value[first], nargs);
}


static ngx_stream_var_variable_t *
ngx_stream_var_add_variable(ngx_conf_t *cf, ngx_stream_var_conf_t *vcf,
    ngx_str_t *name)
{
    ngx_int_t                     index;
    ngx_rbtree_node_t            *node, *sentinel;
    ngx_stream_variable_t        *v;
    ngx_stream_var_variable_t    *var;
    ngx_stream_var_index_node_t  *entry;

    v = ngx_stream_add_variable(cf, name,
                                NGX_STREAM_VAR_CHANGEABLE
                                |NGX_STREAM_VAR_NOCACHEABLE);
    if (v == NULL) {
        return NULL;
    }

    if (v->get_handler != NULL
        && v->get_handler != ngx_stream_var_variable_handler)
    {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "var: variable \"%V\" already "
                           "has other handler", name);
        return NULL;
    }

    if (v->get_handler == ngx_stream_var_variable_handler) {
        index = (ngx_int_t) v->data;

    } else {
        index = ngx_stream_get_variable_index(cf, name);
        if (index == NGX_ERROR) {
            return NULL;
        }
    }

    if (vcf->vars == NULL) {
        vcf->vars = ngx_array_create(cf->pool, 1,
                                     sizeof(ngx_stream_var_variable_t));
        if (vcf->vars == NULL) {
            return NULL;
        }

        vcf->index = ngx_palloc(cf->temp_pool, sizeof(ngx_stream_var_index_t));
        if (vcf->index == NULL) {
            return NULL;
        }

        ngx_rbtree_init(&vcf->index->tree, &vcf->index->sentinel,
                        ngx_rbtree_insert_value);
    }

    node = vcf->index->tree.root;
    sentinel = vcf->index->tree.sentinel;

    while (node != sentinel) {
        if ((ngx_rbtree_key_t) index == node->key) {
            entry = (ngx_stream_var_index_node_t *) node;
            var = vcf->vars->elts;
            return &var[entry->offset];
        }

        node = ((ngx_rbtree_key_t) index < node->key)
               ? node->left : node->right;
    }

    var = ngx_array_push(vcf->vars);
    if (var == NULL) {
        return NULL;
    }

    var->name = *name;
    var->index = index;
    var->conditional_nrules = 0;
    var->default_rule = NGX_STREAM_VAR_NO_RULE;
    var->rules = ngx_array_create(cf->pool, 1, sizeof(ngx_stream_var_rule_t));
    if (var->rules == NULL) {
        return NULL;
    }

    entry = ngx_palloc(cf->temp_pool, sizeof(ngx_stream_var_index_node_t));
    if (entry == NULL) {
        return NULL;
    }

    entry->node.key = index;
    entry->offset = vcf->vars->nelts - 1;
    ngx_rbtree_insert(&vcf->index->tree, &entry->node);

    v->data = (uintptr_t) index;
    v->get_handler = ngx_stream_var_variable_handler;

    return var;
}


static ngx_int_t
ngx_stream_var_compile_value(ngx_conf_t *cf, ngx_str_t *value,
    ngx_stream_complex_value_t *cv)
{
    ngx_stream_compile_complex_value_t  ccv;

    ngx_memzero(&ccv, sizeof(ngx_stream_compile_complex_value_t));
    ngx_memzero(cv, sizeof(ngx_stream_complex_value_t));

    ccv.cf = cf;
    ccv.value = value;
    ccv.complex_value = cv;

    return ngx_stream_compile_complex_value(&ccv);
}


static ngx_int_t
ngx_stream_var_compile_args(ngx_conf_t *cf,
    ngx_stream_var_rule_t *rule, ngx_str_t *value, ngx_uint_t nargs)
{
    ngx_uint_t                   i;
    ngx_stream_complex_value_t  *cv;

#if (nginx_version >= 1031005)
    ngx_int_t                    rc;
    ngx_stream_var_json_node_t  *root;
#endif

    rule->args = ngx_array_create(cf->pool, ngx_max(nargs, 1),
                                  sizeof(ngx_stream_complex_value_t));
    if (rule->args == NULL) {
        return NGX_ERROR;
    }

    for (i = 0; i < nargs; i++) {
        cv = ngx_array_push(rule->args);
        if (cv == NULL) {
            return NGX_ERROR;
        }

        if (ngx_stream_var_compile_value(cf, &value[i], cv)
            != NGX_OK)
        {
            return NGX_ERROR;
        }

        if (rule->func->type == NGX_STREAM_VAR_FUNC_FILE
            && cv->lengths == NULL
            && ngx_conf_full_name(cf->cycle, &cv->value, 0) != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

#if (nginx_version >= 1031005)
    if (rule->func->type == NGX_STREAM_VAR_FUNC_EXTRACT_JSON) {
        cv = rule->args->elts;

        if (cv[1].lengths == NULL) {
            root = ngx_pcalloc(cf->pool, sizeof(ngx_stream_var_json_node_t));
            if (root == NULL) {
                return NGX_ERROR;
            }

            rc = ngx_stream_var_json_parse_path(cf->pool, root, &cv[1].value);
            if (rc == NGX_ERROR) {
                return NGX_ERROR;
            }

            rule->u.json.root = root;
            rule->u.json.invalid = (rc == NGX_ABORT);
        }
    }
#endif

    return NGX_OK;
}


#if (NGX_PCRE)

static ngx_int_t
ngx_stream_var_compile_regex(ngx_conf_t *cf,
    ngx_stream_var_rule_t *rule, ngx_str_t *value)
{
    ngx_regex_compile_t          rc;
    ngx_stream_complex_value_t  *cv;
    u_char                       errstr[NGX_MAX_CONF_ERRSTR];

#if (NGX_PCRE2)
    uint32_t       options;
#else
    unsigned long  options;
#endif

    rule->args = ngx_array_create(cf->pool, 2,
                                  sizeof(ngx_stream_complex_value_t));
    if (rule->args == NULL) {
        return NGX_ERROR;
    }

    cv = ngx_array_push(rule->args);
    if (cv == NULL) {
        return NGX_ERROR;
    }

    if (ngx_stream_var_compile_value(cf, &value[0], cv)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    ngx_memzero(&rc, sizeof(ngx_regex_compile_t));

    rc.pattern = value[1];
    rc.pool = cf->pool;
    rc.err.len = NGX_MAX_CONF_ERRSTR;
    rc.err.data = errstr;

    if (rule->ignore_case) {
        rc.options = NGX_REGEX_CASELESS;
    }

    rule->u.re.regex = ngx_stream_regex_compile(cf, &rc);
    if (rule->u.re.regex == NULL) {
        return NGX_ERROR;
    }

#if (NGX_PCRE2)
    if (pcre2_pattern_info(rule->u.re.regex->regex, PCRE2_INFO_ALLOPTIONS,
                           &options) != 0)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "pcre2_pattern_info() failed");
        return NGX_ERROR;
    }

    rule->u.re.utf8 = (options & PCRE2_UTF) != 0;
#else
    if (pcre_fullinfo(rule->u.re.regex->regex->code,
                      rule->u.re.regex->regex->extra,
                      PCRE_INFO_OPTIONS, &options) != 0)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "pcre_fullinfo() failed");
        return NGX_ERROR;
    }

    rule->u.re.utf8 = (options & PCRE_UTF8) != 0;
#endif

    cv = ngx_array_push(rule->args);
    if (cv == NULL) {
        return NGX_ERROR;
    }

    return ngx_stream_var_compile_value(cf, &value[2], cv);
}

#endif


#if (NGX_OPENSSL)

static ngx_int_t
ngx_stream_var_compile_cipher(ngx_conf_t *cf, ngx_stream_var_rule_t *rule,
    ngx_str_t *value, ngx_uint_t nargs)
{
    char                            *err;
    ngx_str_t                       *parameter;
    ngx_uint_t                       i, j, known, flags;
    ngx_stream_complex_value_t      *cv;
    ngx_stream_var_cipher_options_t  options;
    ngx_str_t                        values[NGX_STREAM_VAR_CIPHER_ARGS];

    if (rule->ignore_case) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "var cipher functions do not support \"-i\"");
        return NGX_ERROR;
    }

    values[NGX_STREAM_VAR_CIPHER_DATA] = value[0];
    values[NGX_STREAM_VAR_CIPHER_KEY] = value[1];

    ngx_str_null(&values[NGX_STREAM_VAR_CIPHER_NAME]);
    ngx_str_null(&values[NGX_STREAM_VAR_CIPHER_IV]);
    ngx_str_null(&values[NGX_STREAM_VAR_CIPHER_AAD]);
    ngx_str_null(&values[NGX_STREAM_VAR_CIPHER_PADDING]);
    ngx_str_set(&values[NGX_STREAM_VAR_CIPHER_FORMAT], "packed");

    flags = 0;

    for (i = 2; i < nargs; i++) {
        for (j = NGX_STREAM_VAR_CIPHER_NAME;
             j < NGX_STREAM_VAR_CIPHER_ARGS;
             j++)
        {
            parameter = &ngx_stream_var_cipher_parameters[j];

            if (value[i].len >= parameter->len
                && ngx_strncmp(value[i].data, parameter->data,
                               parameter->len) == 0)
            {
                break;
            }
        }

        if (j == NGX_STREAM_VAR_CIPHER_ARGS) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "var: invalid cipher parameter");
            return NGX_ERROR;
        }

        if (flags & (1 << j)) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "var: duplicate cipher parameter \"%V\"",
                               &ngx_stream_var_cipher_parameters[j]);
            return NGX_ERROR;
        }

        flags |= 1 << j;
        values[j].data = value[i].data + parameter->len;
        values[j].len = value[i].len - parameter->len;
    }

    if (ngx_stream_var_compile_args(cf, rule, values,
                                    NGX_STREAM_VAR_CIPHER_ARGS)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    rule->u.cipher_flags = flags;
    cv = rule->args->elts;
    known = 0;

    for (i = 0; i < NGX_STREAM_VAR_CIPHER_ARGS; i++) {
        if (cv[i].lengths == NULL) {
            known |= 1 << i;
            values[i] = cv[i].value;
        }
    }

    if (ngx_stream_var_cipher_options(values, flags, known, rule->func->type,
                                      &options, &err) != NGX_OK)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "var: %s", err);
        return NGX_ERROR;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_compile_rsa(ngx_conf_t *cf, ngx_stream_var_rule_t *rule,
    ngx_str_t *value, ngx_uint_t nargs)
{
    char                         *err;
    ngx_str_t                    *parameter;
    ngx_uint_t                    i, j, first, known, flags, signing;
    ngx_pool_cleanup_t           *cln;
    ngx_stream_var_rsa_conf_t    *conf;
    ngx_stream_complex_value_t   *cv;
    ngx_stream_var_rsa_options_t  options;
    ngx_str_t                     values[NGX_STREAM_VAR_RSA_ARGS];
    ngx_str_t                     oaep_hash = ngx_string("oaep_hash=");

    if (rule->ignore_case) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "var RSA functions do not support \"-i\"");
        return NGX_ERROR;
    }

    signing = (rule->func->type == NGX_STREAM_VAR_FUNC_RSA_SIGN
               || rule->func->type == NGX_STREAM_VAR_FUNC_RSA_VERIFY);
    first = rule->func->type == NGX_STREAM_VAR_FUNC_RSA_VERIFY ? 3 : 2;

    ngx_memzero(values, sizeof(values));
    values[NGX_STREAM_VAR_RSA_DATA] = value[0];
    values[NGX_STREAM_VAR_RSA_KEY] = value[1];

    if (first == 3) {
        values[NGX_STREAM_VAR_RSA_SIGNATURE] = value[2];
    }

    if (signing) {
        ngx_str_set(&values[NGX_STREAM_VAR_RSA_PADDING], "pss");

    } else {
        ngx_str_set(&values[NGX_STREAM_VAR_RSA_PADDING], "oaep");
    }

    ngx_str_set(&values[NGX_STREAM_VAR_RSA_HASH], "sha256");
    ngx_str_set(&values[NGX_STREAM_VAR_RSA_SALT_LENGTH], "digest");
    flags = 0;

    for (i = first; i < nargs; i++) {
        for (j = NGX_STREAM_VAR_RSA_PADDING; j < NGX_STREAM_VAR_RSA_ARGS; j++) {
            parameter = &ngx_stream_var_rsa_parameters[j];
            if (j == NGX_STREAM_VAR_RSA_HASH && !signing) {
                parameter = &oaep_hash;
            }

            if (value[i].len >= parameter->len
                && ngx_strncmp(value[i].data, parameter->data,
                               parameter->len) == 0)
            {
                break;
            }
        }

        if (j == NGX_STREAM_VAR_RSA_ARGS) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "var: invalid RSA parameter");
            return NGX_ERROR;
        }

        if (flags & (1 << j)) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "var: duplicate RSA parameter \"%V\"",
                               parameter);
            return NGX_ERROR;
        }

        flags |= 1 << j;
        values[j].data = value[i].data + parameter->len;
        values[j].len = value[i].len - parameter->len;
    }

    if (ngx_stream_var_compile_args(cf, rule, values, NGX_STREAM_VAR_RSA_ARGS)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    cv = rule->args->elts;
    known = 0;

    for (i = 0; i < NGX_STREAM_VAR_RSA_ARGS; i++) {
        if (cv[i].lengths == NULL) {
            known |= 1 << i;
            values[i] = cv[i].value;
        }
    }

    if (ngx_stream_var_rsa_options(values, flags, known, rule->func->type,
                                   &options, &err) != NGX_OK)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "var: %s", err);
        return NGX_ERROR;
    }

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_stream_var_rsa_conf_t));
    if (conf == NULL) {
        return NGX_ERROR;
    }

    rule->u.rsa = conf;
    conf->flags = flags;
    conf->prefix = cf->cycle->conf_prefix;

    if (cv[NGX_STREAM_VAR_RSA_KEY].lengths == NULL
        && cv[NGX_STREAM_VAR_RSA_PASSWORD].lengths == NULL)
    {
        conf->key = ngx_stream_var_rsa_load_key(
                        cf->pool, &conf->prefix,
                        &values[NGX_STREAM_VAR_RSA_KEY],
                        &values[NGX_STREAM_VAR_RSA_PASSWORD],
                        options.private_key);
        if (conf->key == NULL) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "var: invalid RSA key");
            return NGX_ERROR;
        }

        cln = ngx_pool_cleanup_add(cf->pool, 0);
        if (cln == NULL) {
            EVP_PKEY_free(conf->key);
            conf->key = NULL;
            return NGX_ERROR;
        }

        cln->handler = ngx_stream_var_rsa_free_key;
        cln->data = conf->key;
    }

    return NGX_OK;
}

#endif


static ngx_stream_var_ctx_t *
ngx_stream_var_get_ctx(ngx_stream_session_t *s)
{
    ngx_stream_var_ctx_t  *ctx;

    /* attempt to get the current request context */

    ctx = ngx_stream_get_module_ctx(s, ngx_stream_var_module);
    if (ctx != NULL) {
        return ctx;
    }

    /* if the context does not exist, create and attach it to the request */

    ctx = ngx_pcalloc(s->connection->pool, sizeof(ngx_stream_var_ctx_t));
    if (ctx == NULL) {
        return NULL;
    }

    ngx_stream_set_ctx(s, ctx, ngx_stream_var_module);

    return ctx;
}


static ngx_int_t
ngx_stream_var_get_cached_random(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_uint_t                      i;
    ngx_stream_var_ctx_t           *ctx;
    ngx_stream_var_random_value_t  *values;

    ctx = ngx_stream_var_get_ctx(s);
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    if (ctx->random_values == NULL) {
        return NGX_DECLINED;
    }

    values = ctx->random_values->elts;

    for (i = 0; i < ctx->random_values->nelts; i++) {
        if (values[i].rule == rule) {
            v->len = values[i].value.len;
            v->data = values[i].value.data;

            return NGX_OK;
        }
    }

    return NGX_DECLINED;
}


static ngx_int_t
ngx_stream_var_cache_random(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_stream_var_ctx_t           *ctx;
    ngx_stream_var_random_value_t  *value;

    ctx = ngx_stream_var_get_ctx(s);
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    if (ctx->random_values == NULL) {
        ctx->random_values =
            ngx_array_create(s->connection->pool, 2,
                             sizeof(ngx_stream_var_random_value_t));
        if (ctx->random_values == NULL) {
            return NGX_ERROR;
        }
    }

    value = ngx_array_push(ctx->random_values);
    if (value == NULL) {
        return NGX_ERROR;
    }

    value->rule = rule;
    value->value.len = v->len;
    value->value.data = v->data;

    return NGX_OK;
}


#if (NGX_OPENSSL)

static ngx_int_t
ngx_stream_var_crypto_compare(ngx_stream_var_crypto_value_t *a,
    ngx_stream_var_crypto_value_t *b)
{
    size_t      len;
    ngx_int_t   rc;
    ngx_uint_t  i;

    if (a->rule != b->rule) {
        return (uintptr_t) a->rule < (uintptr_t) b->rule ? -1 : 1;
    }

    if (a->nargs != b->nargs) {
        return a->nargs < b->nargs ? -1 : 1;
    }

    for (i = 0; i < a->nargs; i++) {
        len = ngx_min(a->args[i].len, b->args[i].len);

        if (len) {
            rc = ngx_memcmp(a->args[i].data, b->args[i].data, len);
            if (rc) {
                return rc;
            }
        }

        if (a->args[i].len != b->args[i].len) {
            return a->args[i].len < b->args[i].len ? -1 : 1;
        }
    }

    return 0;
}


static void
ngx_stream_var_crypto_insert(ngx_rbtree_node_t *temp, ngx_rbtree_node_t *node,
    ngx_rbtree_node_t *sentinel)
{
    ngx_int_t            rc;
    ngx_rbtree_node_t  **p;

    for ( ;; ) {
        if (node->key < temp->key) {
            p = &temp->left;

        } else if (node->key > temp->key) {
            p = &temp->right;

        } else {
            rc = ngx_stream_var_crypto_compare(
                     (ngx_stream_var_crypto_value_t *) node,
                     (ngx_stream_var_crypto_value_t *) temp);
            p = (rc < 0) ? &temp->left : &temp->right;
        }

        if (*p == sentinel) {
            break;
        }

        temp = *p;
    }

    *p = node;
    node->parent = temp;
    node->left = sentinel;
    node->right = sentinel;
    ngx_rbt_red(node);
}


static ngx_stream_var_crypto_value_t *
ngx_stream_var_crypto_lookup(ngx_stream_var_crypto_ctx_t *index,
    ngx_stream_var_crypto_value_t *value)
{
    ngx_int_t                       rc;
    ngx_rbtree_node_t              *node, *sentinel;
    ngx_stream_var_crypto_value_t  *entry;

    node = index->tree.root;
    sentinel = index->tree.sentinel;

    while (node != sentinel) {
        if (value->node.key < node->key) {
            node = node->left;

        } else if (value->node.key > node->key) {
            node = node->right;

        } else {
            entry = (ngx_stream_var_crypto_value_t *) node;
            rc = ngx_stream_var_crypto_compare(value, entry);
            if (rc == 0) {
                return entry;
            }

            node = rc < 0 ? node->left : node->right;
        }
    }

    return NULL;
}


static void
ngx_stream_var_crypto_cleanup(void *data)
{
    ngx_stream_var_crypto_ctx_t  *cache = data;

    ngx_uint_t                      i;
    ngx_rbtree_node_t              *node, *sentinel;
    ngx_stream_var_crypto_value_t  *entry;

    sentinel = cache->tree.sentinel;

    while (cache->tree.root != sentinel) {
        node = ngx_rbtree_min(cache->tree.root, sentinel);
        entry = (ngx_stream_var_crypto_value_t *) node;
        ngx_rbtree_delete(&cache->tree, node);

        for (i = 0; i < entry->nargs; i++) {
            if (entry->args[i].len) {
                OPENSSL_cleanse(entry->args[i].data, entry->args[i].len);
            }
        }
    }
}


static ngx_stream_var_crypto_ctx_t *
ngx_stream_var_crypto_get_cache(ngx_stream_session_t *s)
{
    ngx_pool_cleanup_t           *cln;
    ngx_stream_var_ctx_t         *ctx;
    ngx_stream_var_crypto_ctx_t  *cache;

    ctx = ngx_stream_var_get_ctx(s);
    if (ctx == NULL) {
        return NULL;
    }

    if (ctx->crypto_values == NULL) {
        cln = ngx_pool_cleanup_add(s->connection->pool,
                                   sizeof(ngx_stream_var_crypto_ctx_t));
        if (cln == NULL) {
            return NULL;
        }

        cln->handler = ngx_stream_var_crypto_cleanup;
        cache = cln->data;
        ngx_rbtree_init(&cache->tree, &cache->sentinel,
                        ngx_stream_var_crypto_insert);
        ctx->crypto_values = cache;
    }

    return ctx->crypto_values;
}


static void
ngx_stream_var_crypto_hash(ngx_stream_var_crypto_value_t *value)
{
    uint32_t    hash;
    ngx_uint_t  i;

    ngx_crc32_init(hash);
    ngx_crc32_update(&hash, (u_char *) &value->rule, sizeof(value->rule));
    ngx_crc32_update(&hash, (u_char *) &value->nargs, sizeof(value->nargs));

    for (i = 0; i < value->nargs; i++) {
        ngx_crc32_update(&hash, (u_char *) &value->args[i].len,
                         sizeof(value->args[i].len));
        if (value->args[i].len) {
            ngx_crc32_update(&hash, value->args[i].data, value->args[i].len);
        }
    }

    ngx_crc32_final(hash);
    value->node.key = hash;
}


static ngx_int_t
ngx_stream_var_crypto_store(ngx_pool_t *pool,
    ngx_stream_var_crypto_ctx_t *cache, ngx_stream_var_crypto_value_t *value)
{
    size_t                          total;
    u_char                         *p;
    ngx_uint_t                      i;
    ngx_stream_var_crypto_value_t  *entry;

    total = sizeof(ngx_stream_var_crypto_value_t);

    for (i = 0; i < value->nargs; i++) {
        if (value->args[i].len > NGX_MAX_SIZE_T_VALUE - total) {
            return NGX_ERROR;
        }

        total += value->args[i].len;
    }

    entry = ngx_palloc(pool, total);
    if (entry == NULL) {
        return NGX_ERROR;
    }

    entry->node.key = value->node.key;
    entry->rule = value->rule;
    entry->nargs = value->nargs;
    entry->value = value->value;
    p = (u_char *) (entry + 1);

    for (i = 0; i < value->nargs; i++) {
        entry->args[i].len = value->args[i].len;
        entry->args[i].data = p;
        if (value->args[i].len) {
            p = ngx_cpymem(p, value->args[i].data, value->args[i].len);
        }
    }

    ngx_rbtree_insert(&cache->tree, &entry->node);
    return NGX_OK;
}

#endif


static ngx_int_t
ngx_stream_var_select_rule(ngx_stream_session_t *s,
    ngx_stream_var_variable_t *var, ngx_stream_var_rule_t **rule)
{
    ngx_uint_t              i;
    ngx_stream_var_rule_t  *rules;

#if !(NGX_EXPR)
    ngx_str_t               val;
#endif

    rules = var->rules->elts;

    for (i = 0; i < var->conditional_nrules; i++) {

#if (NGX_EXPR)
        if (ngx_stream_expr_get_result(s, rules[i].expr_id)
            != NGX_EXPR_WHEN_HIT)
        {
            continue;
        }
#else
        if (ngx_stream_complex_value(s, rules[i].filter, &val) != NGX_OK) {
            return NGX_ERROR;
        }

        if (val.len == 0 || (val.len == 1 && val.data[0] == '0')) {
            if (!rules[i].negative) {
                continue;
            }

        } else {
            if (rules[i].negative) {
                continue;
            }
        }
#endif

        *rule = &rules[i];

        return NGX_OK;
    }

    if (var->default_rule != NGX_STREAM_VAR_NO_RULE) {
        *rule = &rules[var->default_rule];
        return NGX_OK;
    }

    return NGX_DECLINED;
}


static ngx_int_t
ngx_stream_var_variable_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, uintptr_t data)
{
    ngx_int_t                   rc;
    ngx_uint_t                  index;
    ngx_stream_var_ctx_t       *ctx;
    ngx_stream_var_conf_t      *vcf;
    ngx_stream_var_eval_t       eval, *p;
    ngx_stream_var_rule_t      *rule;
    ngx_stream_var_variable_t  *var, **vars;

    ngx_memzero(v, sizeof(ngx_stream_variable_value_t));

    vcf = ngx_stream_get_module_srv_conf(s, ngx_stream_var_module);
    index = (ngx_uint_t) data;

    if (vcf == NULL || vcf->indexed_vars == NULL
        || index >= vcf->nindexed_vars)
    {
        ngx_log_debug0(NGX_LOG_DEBUG_STREAM, s->connection->log, 0,
                       "var: not variable defined");
        v->not_found = 1;
        return NGX_OK;
    }

    vars = vcf->indexed_vars[index / NGX_STREAM_VAR_PAGE_SIZE];
    var = vars != NULL ? vars[index % NGX_STREAM_VAR_PAGE_SIZE] : NULL;

    if (var == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_STREAM, s->connection->log, 0,
                   "var: variable \"%V\" definition found", &var->name);

    ctx = ngx_stream_var_get_ctx(s);
    if (ctx == NULL) {
        v->not_found = 1;
        return NGX_ERROR;
    }

    for (p = ctx->evaluating; p != NULL; p = p->prev) {
        if (p->index == index) {
            ngx_log_error(NGX_LOG_ERR, s->connection->log, 0,
                          "var: circular reference detected "
                          "for variable \"%V\"", &var->name);
            v->not_found = 1;
            return NGX_ERROR;
        }
    }

    /* Variable handlers complete synchronously. */

    eval.index = index;
    eval.prev = ctx->evaluating;
    ctx->evaluating = &eval;

    rc = ngx_stream_var_select_rule(s, var, &rule);

    if (rc == NGX_ERROR) {
        ctx->evaluating = eval.prev;
        return NGX_ERROR;
    }

    if (rc != NGX_OK) {
        ctx->evaluating = eval.prev;
        v->not_found = 1;
        return NGX_OK;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_STREAM, s->connection->log, 0,
                   "var: evaluating the expression of variable \"%V\"",
                   &var->name);

    rc = rule->func->handler(s, v, rule);

    ctx->evaluating = eval.prev;

    if (rc != NGX_OK || v->not_found) {
        v->len = 0;
        v->data = NULL;
        v->valid = 0;
        v->not_found = 1;
        return NGX_OK;
    }

    v->valid = 1;
    v->no_cacheable = 0;

    ngx_log_debug2(NGX_LOG_DEBUG_STREAM, s->connection->log, 0,
                   "var: evaluated variable \"%V\", length: %uz",
                   &var->name, v->len);

    return NGX_OK;
}


#if (NGX_PCRE)

static ngx_int_t
ngx_stream_var_helper_regex_init(ngx_stream_session_t *s,
    ngx_stream_var_regex_exec_t *ctx)
{
    ngx_stream_core_main_conf_t  *cmcf;

    cmcf = ngx_stream_get_module_main_conf(s, ngx_stream_core_module);

    ctx->captures_size = ngx_max(cmcf->ncaptures, 3);

    if (s->captures == NULL) {
        s->captures = ngx_palloc(s->connection->pool,
                                 ctx->captures_size * sizeof(int));
        if (s->captures == NULL) {
            return NGX_ERROR;
        }
    }

#if (NGX_PCRE2)
    ctx->match_data = pcre2_match_data_create(ctx->captures_size / 3, NULL);
    if (ctx->match_data == NULL) {
        return NGX_ERROR;
    }
#endif

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_helper_regex_exec(ngx_stream_session_t *s,
    ngx_stream_regex_t *re, ngx_str_t *str, size_t start_offset,
    ngx_stream_var_regex_exec_t *ctx)
{
    ngx_int_t                     rc, index;
    ngx_uint_t                    i, n;
    ngx_stream_variable_value_t  *vv;

#if (NGX_PCRE2)
    size_t  *ov;

    rc = pcre2_match(re->regex, str->data, str->len, start_offset, 0,
                     ctx->match_data, NULL);

    if (rc > 0) {
        ov = pcre2_get_ovector_pointer(ctx->match_data);

        for (i = 0; i < (ngx_uint_t) rc; i++) {
            s->captures[i * 2] = ov[i * 2];
            s->captures[i * 2 + 1] = ov[i * 2 + 1];
        }
    }
#else
    rc = pcre_exec(re->regex->code, re->regex->extra,
                   (const char *) str->data, str->len, start_offset, 0,
                   s->captures, ctx->captures_size);
#endif

    if (rc == NGX_REGEX_NO_MATCHED) {
        return NGX_DECLINED;
    }

    if (rc < 0) {
        ngx_log_error(NGX_LOG_ALERT, s->connection->log, 0,
                      ngx_regex_exec_n " failed: %i on \"%V\" using \"%V\"",
                      rc, str, &re->name);
        return NGX_ERROR;
    }

    s->ncaptures = rc * 2;
    s->captures_data = str->data;

    for (i = 0; i < re->nvariables; i++) {
        n = re->variables[i].capture;
        index = re->variables[i].index;
        vv = &s->variables[index];

        if (n >= s->ncaptures || s->captures[n] < 0) {
            *vv = ngx_stream_variable_null_value;
            continue;
        }

        vv->len = s->captures[n + 1] - s->captures[n];
        vv->valid = 1;
        vv->no_cacheable = 0;
        vv->not_found = 0;
        vv->data = &str->data[s->captures[n]];
    }

    for (i = 2; i < s->ncaptures; i += 2) {
        if (s->captures[i] < 0) {
            s->captures[i] = 0;
            s->captures[i + 1] = 0;
        }
    }

    return NGX_OK;
}


static void
ngx_stream_var_helper_regex_cleanup(ngx_stream_var_regex_exec_t *ctx)
{
#if (NGX_PCRE2)
    pcre2_match_data_free(ctx->match_data);
#else
    (void) ctx;
#endif
}


static ngx_int_t
ngx_stream_var_helper_add_part(ngx_array_t *parts, u_char *data, size_t len,
    size_t *total)
{
    ngx_str_t  *part;

    if (len == 0) {
        return NGX_OK;
    }

    if (len > NGX_STREAM_VAR_MAX_LEN - *total) {
        return NGX_ERROR;
    }

    part = ngx_array_push(parts);
    if (part == NULL) {
        return NGX_ERROR;
    }

    part->data = data;
    part->len = len;
    *total += len;

    return NGX_OK;
}


#endif


static ngx_int_t
ngx_stream_var_helper_check_str_is_num(ngx_str_t val)
{
    ngx_int_t   num;
    ngx_str_t   val_abs;
    ngx_uint_t  decimal_places;
    ngx_uint_t  i;

    val_abs = val;
    decimal_places = 0;

    if (val_abs.len > 0 && val_abs.data[0] == '-') {
        val_abs.data++;
        val_abs.len--;
    }

    if (val_abs.len == 0) {
        return NGX_ERROR;
    }

    for (i = 0; i < val_abs.len; i++) {
        if (val_abs.data[i] == '.') {
            decimal_places = val_abs.len - i - 1;
            break;
        }
    }

    if (decimal_places == 0) {
        num = ngx_atoi(val_abs.data, val_abs.len);

    } else {
        num = ngx_atofp(val_abs.data, val_abs.len, decimal_places);
    }

    if (num == NGX_ERROR) {
        return NGX_ERROR;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_helper_auto_atoi(ngx_str_t val, ngx_int_t *int_val)
{
    ngx_int_t  is_negative;

    is_negative = 0;

    if (val.len == 0) {
        return NGX_ERROR;
    }

    if (val.data[0] == '-') {
        if (val.len == 1) {
            return NGX_ERROR;
        }

        *int_val = ngx_atoi(val.data + 1, val.len - 1);
        is_negative = 1;

    } else {
        *int_val = ngx_atoi(val.data, val.len);
    }

    if (*int_val == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (is_negative) {
        *int_val = -*int_val;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_helper_auto_atofp(ngx_str_t val1, ngx_str_t val2,
    ngx_int_t *int_val1, ngx_int_t *int_val2)
{
    ngx_uint_t  decimal_places1, decimal_places2, max_decimal_places;
    ngx_uint_t  is_negative1, is_negative2;
    ngx_uint_t  i;

    decimal_places1 = 0;
    decimal_places2 = 0;
    is_negative1 = 0;
    is_negative2 = 0;

    if (val1.len == 0 || val2.len == 0) {
        return NGX_ERROR;
    }

    if (val1.data[0] == '-') {
        if (val1.len == 1) {
            return NGX_ERROR;
        }

        is_negative1 = 1;
        val1.data++;
        val1.len--;
    }

    if (val2.data[0] == '-') {
        if (val2.len == 1) {
            return NGX_ERROR;
        }

        is_negative2 = 1;
        val2.data++;
        val2.len--;
    }

    for (i = 0; i < val1.len; i++) {
        if (val1.data[i] == '.') {
            decimal_places1 = val1.len - i - 1;
            break;
        }
    }

    for (i = 0; i < val2.len; i++) {
        if (val2.data[i] == '.') {
            decimal_places2 = val2.len - i - 1;
            break;
        }
    }

    max_decimal_places = ngx_max(decimal_places1, decimal_places2);

    if (max_decimal_places == 0) {
        *int_val1 = ngx_atoi(val1.data, val1.len);
        *int_val2 = ngx_atoi(val2.data, val2.len);

    } else {
        *int_val1 = ngx_atofp(val1.data, val1.len, max_decimal_places);
        *int_val2 = ngx_atofp(val2.data, val2.len, max_decimal_places);
    }

    if (*int_val1 == NGX_ERROR || *int_val2 == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (is_negative1 == 1) {
        *int_val1 = -*int_val1;
    }

    if (is_negative2 == 1) {
        *int_val2 = -*int_val2;
    }

    return NGX_OK;
}


#if (nginx_version >= 1031003)

static uint64_t
ngx_stream_var_helper_random64(void)
{
    static uint64_t  counter, key[2];

    if (counter == 0) {
#if (NGX_OPENSSL)
        if (RAND_bytes((u_char *) key, 16) != 1)
#endif
        {
            key[0] = ((uint64_t) ngx_random() << 32)
                     | (uint32_t) ngx_random();
            key[1] = ((uint64_t) ngx_random() << 32)
                     | (uint32_t) ngx_random();
            key[0] ^= (uint64_t) ngx_pid << 16;
            key[1] ^= (uint64_t) ngx_time();
        }
    }

    counter++;

    return ngx_siphash(key[0], key[1], (u_char *) &counter,
                       sizeof(counter));
}

#endif


/*
 * same as ngx_strlcasestrn(), but case-sensitive.
 * ngx_stream_var_helper_strlstrn() is intended to search for static substring
 * with known length in string until the argument last. The argument n
 * must be length of the second substring - 1.
 */
static u_char *
ngx_stream_var_helper_strlstrn(u_char *s1, u_char *last, u_char *s2, size_t n)
{
    ngx_uint_t  c1, c2;

    c2 = (ngx_uint_t) *s2++;

    last -= n;

    do {
        do {
            if (s1 >= last) {
                return NULL;
            }

            c1 = (ngx_uint_t) *s1++;

        } while (c1 != c2);

    } while (ngx_strncmp(s1, s2, n) != 0);

    return --s1;
}


#if (NGX_OPENSSL)

static ngx_int_t
ngx_stream_var_crypto_equal(ngx_str_t *value, const char *text)
{
    size_t  len;

    len = ngx_strlen(text);

    if (value->len == len && ngx_strncmp(value->data, text, len) == 0) {
        return NGX_OK;
    }

    return NGX_DECLINED;
}


static ngx_int_t
ngx_stream_var_cipher_options(ngx_str_t *values, ngx_uint_t flags,
    ngx_uint_t known, ngx_stream_var_func_e type,
    ngx_stream_var_cipher_options_t *options, char **err)
{
    size_t                    key_len;
    ngx_str_t                 default_name, *name;
    ngx_uint_t                chacha;
    ngx_stream_var_cipher_t  *cipher;

    ngx_memzero(options, sizeof(ngx_stream_var_cipher_options_t));
    *err = "invalid cipher parameters";

    options->encrypt = (type == NGX_STREAM_VAR_FUNC_AES_ENCRYPT
                        || type == NGX_STREAM_VAR_FUNC_CHACHA20_ENCRYPT);
    chacha = (type == NGX_STREAM_VAR_FUNC_CHACHA20_ENCRYPT
              || type == NGX_STREAM_VAR_FUNC_CHACHA20_DECRYPT);
    key_len = 0;

    if (known & (1 << NGX_STREAM_VAR_CIPHER_KEY)) {
        key_len = values[NGX_STREAM_VAR_CIPHER_KEY].len;

        if ((chacha && key_len != 32)
            || (!chacha && key_len != 16 && key_len != 24 && key_len != 32))
        {
            *err = "invalid cipher key length";
            return NGX_ERROR;
        }
    }

    cipher = NULL;

    if (chacha) {
        if (flags & (1 << NGX_STREAM_VAR_CIPHER_NAME)) {
            *err = "cipher is only supported by AES functions";
            return NGX_ERROR;
        }

        cipher = &ngx_stream_var_chacha20_cipher;

    } else if (known & (1 << NGX_STREAM_VAR_CIPHER_NAME)) {
        name = &values[NGX_STREAM_VAR_CIPHER_NAME];

        if (!(flags & (1 << NGX_STREAM_VAR_CIPHER_NAME))) {
            if (key_len == 24) {
                ngx_str_set(&default_name, "aes-192-gcm");

            } else if (key_len == 32) {
                ngx_str_set(&default_name, "aes-256-gcm");

            } else {
                ngx_str_set(&default_name, "aes-128-gcm");
            }

            name = &default_name;
        }

        for (cipher = ngx_stream_var_aes_ciphers; cipher->name.len; cipher++) {
            if (name->len == cipher->name.len
                && ngx_strncasecmp(name->data, cipher->name.data, name->len)
                   == 0)
            {
                break;
            }
        }

        if (cipher->name.len == 0) {
            *err = "unsupported AES cipher";
            return NGX_ERROR;
        }
    }

    if (cipher != NULL) {
        if (key_len && key_len != cipher->key_len) {
            *err = "invalid cipher key length";
            return NGX_ERROR;
        }

        options->cipher = cipher;
        options->padding = cipher->padding;

        if ((flags & (1 << NGX_STREAM_VAR_CIPHER_AAD)) && !cipher->tag_len) {
            *err = "aad is only supported by authenticated ciphers";
            return NGX_ERROR;
        }

        if ((flags & (1 << NGX_STREAM_VAR_CIPHER_PADDING))
            && !cipher->padding)
        {
            *err = "padding is only supported by CBC and ECB ciphers";
            return NGX_ERROR;
        }

        if (flags & (1 << NGX_STREAM_VAR_CIPHER_IV)) {
            if (cipher->iv_len == 0
                || ((known & (1 << NGX_STREAM_VAR_CIPHER_IV))
                    && values[NGX_STREAM_VAR_CIPHER_IV].len != cipher->iv_len))
            {
                *err = "invalid cipher IV length";
                return NGX_ERROR;
            }
        }
    }

    if ((known & (1 << NGX_STREAM_VAR_CIPHER_PADDING))
        && (flags & (1 << NGX_STREAM_VAR_CIPHER_PADDING)))
    {
        name = &values[NGX_STREAM_VAR_CIPHER_PADDING];

        if (ngx_stream_var_crypto_equal(name, "pkcs7") == NGX_OK) {
            options->padding = 1;

        } else if (ngx_stream_var_crypto_equal(name, "none") == NGX_OK) {
            options->padding = 0;

        } else {
            *err = "invalid cipher padding";
            return NGX_ERROR;
        }
    }

    if (known & (1 << NGX_STREAM_VAR_CIPHER_FORMAT)) {
        name = &values[NGX_STREAM_VAR_CIPHER_FORMAT];

        if (ngx_stream_var_crypto_equal(name, "packed") == NGX_OK) {
            options->packed = 1;

            if (!options->encrypt
                && (flags & (1 << NGX_STREAM_VAR_CIPHER_IV)))
            {
                *err = "iv cannot be used with packed decryption";
                return NGX_ERROR;
            }

        } else if (ngx_stream_var_crypto_equal(name, "raw") == NGX_OK) {
            if (options->cipher != NULL && options->cipher->iv_len
                && !(flags & (1 << NGX_STREAM_VAR_CIPHER_IV)))
            {
                *err = "raw format requires an explicit IV";
                return NGX_ERROR;
            }

        } else {
            *err = "invalid cipher format";
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


static const EVP_MD *
ngx_stream_var_rsa_digest(ngx_str_t *name)
{
    if (ngx_stream_var_crypto_equal(name, "sha256") == NGX_OK) {
        return EVP_sha256();
    }

    if (ngx_stream_var_crypto_equal(name, "sha384") == NGX_OK) {
        return EVP_sha384();
    }

    if (ngx_stream_var_crypto_equal(name, "sha512") == NGX_OK) {
        return EVP_sha512();
    }

    if (ngx_stream_var_crypto_equal(name, "sha1") == NGX_OK) {
        return EVP_sha1();
    }

    return NULL;
}


static ngx_int_t
ngx_stream_var_rsa_options(ngx_str_t *values, ngx_uint_t flags,
    ngx_uint_t known, ngx_stream_var_func_e type,
    ngx_stream_var_rsa_options_t *options, char **err)
{
    ngx_int_t   salt_length;
    ngx_str_t  *value;

    ngx_memzero(options, sizeof(ngx_stream_var_rsa_options_t));
    options->signing = (type == NGX_STREAM_VAR_FUNC_RSA_SIGN
                        || type == NGX_STREAM_VAR_FUNC_RSA_VERIFY);
    options->private_key = (type == NGX_STREAM_VAR_FUNC_RSA_SIGN
                            || type == NGX_STREAM_VAR_FUNC_RSA_DECRYPT);
    options->cache = (type == NGX_STREAM_VAR_FUNC_RSA_SIGN
                      || type == NGX_STREAM_VAR_FUNC_RSA_ENCRYPT);
    options->verify = type == NGX_STREAM_VAR_FUNC_RSA_VERIFY;
    *err = "invalid RSA parameters";

    if (!options->private_key && (flags & (1 << NGX_STREAM_VAR_RSA_PASSWORD))) {
        *err = "password is only supported by RSA private key operations";
        return NGX_ERROR;
    }

    if (options->signing && (flags & (1 << NGX_STREAM_VAR_RSA_LABEL))) {
        *err = "label is only supported by RSA OAEP operations";
        return NGX_ERROR;
    }

    if (!options->signing && (flags & (1 << NGX_STREAM_VAR_RSA_SALT_LENGTH))) {
        *err = "salt_length is only supported by RSA PSS operations";
        return NGX_ERROR;
    }

    if (known & (1 << NGX_STREAM_VAR_RSA_PADDING)) {
        value = &values[NGX_STREAM_VAR_RSA_PADDING];

        if (!options->signing
            && ngx_stream_var_crypto_equal(value, "oaep") == NGX_OK)
        {
            options->padding = RSA_PKCS1_OAEP_PADDING;

        } else if (options->signing
                   && ngx_stream_var_crypto_equal(value, "pss") == NGX_OK)
        {
            options->padding = RSA_PKCS1_PSS_PADDING;

        } else if (options->signing
                   && ngx_stream_var_crypto_equal(value, "pkcs1") == NGX_OK)
        {
            options->padding = RSA_PKCS1_PADDING;

            if (flags & ((1 << NGX_STREAM_VAR_RSA_MGF1_HASH)
                         | (1 << NGX_STREAM_VAR_RSA_SALT_LENGTH)))
            {
                *err = "mgf1_hash and salt_length cannot be used with pkcs1";
                return NGX_ERROR;
            }

        } else {
            *err = "invalid RSA padding";
            return NGX_ERROR;
        }
    }

    if (known & (1 << NGX_STREAM_VAR_RSA_HASH)) {
        options->md = ngx_stream_var_rsa_digest(
                          &values[NGX_STREAM_VAR_RSA_HASH]);
        if (options->md == NULL) {
            *err = "unsupported RSA hash";
            return NGX_ERROR;
        }
    }

    options->mgf1_md = options->md;

    if ((flags & (1 << NGX_STREAM_VAR_RSA_MGF1_HASH))
        && (known & (1 << NGX_STREAM_VAR_RSA_MGF1_HASH)))
    {
        options->mgf1_md = ngx_stream_var_rsa_digest(
                              &values[NGX_STREAM_VAR_RSA_MGF1_HASH]);
        if (options->mgf1_md == NULL) {
            *err = "unsupported RSA MGF1 hash";
            return NGX_ERROR;
        }
    }

    if (options->signing && (known & (1 << NGX_STREAM_VAR_RSA_SALT_LENGTH))) {
        value = &values[NGX_STREAM_VAR_RSA_SALT_LENGTH];

        if (ngx_stream_var_crypto_equal(value, "digest") == NGX_OK) {
            options->salt_length = RSA_PSS_SALTLEN_DIGEST;

        } else if (options->verify
                   && ngx_stream_var_crypto_equal(value, "auto") == NGX_OK)
        {
            options->salt_length = RSA_PSS_SALTLEN_AUTO;

        } else {
            salt_length = ngx_atoi(value->data, value->len);
            if (salt_length == NGX_ERROR || salt_length > INT_MAX) {
                *err = "invalid RSA PSS salt length";
                return NGX_ERROR;
            }

            options->salt_length = (int) salt_length;
        }
    }

    if ((known & (1 << NGX_STREAM_VAR_RSA_LABEL))
        && values[NGX_STREAM_VAR_RSA_LABEL].len > INT_MAX)
    {
        *err = "RSA OAEP label is too long";
        return NGX_ERROR;
    }

    return NGX_OK;
}


static int
ngx_stream_var_rsa_password(char *buf, int size, int rwflag, void *data)
{
    ngx_str_t  *password = data;

    if (size <= 0 || password->len > (size_t) size) {
        return 0;
    }

    if (password->len) {
        ngx_memcpy(buf, password->data, password->len);
    }

    return (int) password->len;
}


static EVP_PKEY *
ngx_stream_var_rsa_load_key(ngx_pool_t *pool, ngx_str_t *prefix,
    ngx_str_t *source, ngx_str_t *password, ngx_uint_t private_key)
{
    BIO             *bio;
    u_char          *p;
    EVP_PKEY        *key;
    ngx_str_t        path;
    ngx_file_info_t  fi;

    if (source->len == 0 || source->len > INT_MAX
        || ngx_strlchr(source->data, source->data + source->len, '\0')
           != NULL)
    {
        return NULL;
    }

    ERR_clear_error();

    if (source->len >= 5 && ngx_strncmp(source->data, "data:", 5) == 0) {
        bio = BIO_new_mem_buf(source->data + 5, (int) (source->len - 5));

    } else {
        path = *source;

        if (ngx_get_full_name(pool, prefix, &path) != NGX_OK) {
            return NULL;
        }

        p = ngx_pnalloc(pool, path.len + 1);
        if (p == NULL) {
            return NULL;
        }

        ngx_memcpy(p, path.data, path.len);
        p[path.len] = '\0';

        if (ngx_file_info(p, &fi) == NGX_FILE_ERROR || !ngx_is_file(&fi)) {
            return NULL;
        }

        bio = BIO_new_file((char *) p, "r");
    }

    if (bio == NULL) {
        ERR_clear_error();
        return NULL;
    }

    if (private_key) {
        key = PEM_read_bio_PrivateKey(bio, NULL, ngx_stream_var_rsa_password,
                                      password);

    } else {
        key = PEM_read_bio_PUBKEY(bio, NULL, ngx_stream_var_rsa_password,
                                  password);
    }

    BIO_free(bio);
    ERR_clear_error();

    if (key != NULL && EVP_PKEY_base_id(key) != EVP_PKEY_RSA) {
        EVP_PKEY_free(key);
        return NULL;
    }

    return key;
}


static void
ngx_stream_var_rsa_free_key(void *data)
{
    EVP_PKEY_free(data);
}

#endif


static ngx_int_t
ngx_stream_var_set_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_str_t                    val;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    v->len = val.len;
    v->data = val.data;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_len_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p;
    ngx_str_t                    val;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    p = ngx_pnalloc(s->connection->pool, NGX_INT_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_sprintf(p, "%uz", val.len) - p;
    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_file_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    size_t                       size;
    u_char                      *p;
    ssize_t                      n;
    ngx_str_t                    val, path;
    ngx_file_t                   file;
    ngx_open_file_info_t         of;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (args[0].lengths == NULL) {
        path = args[0].value;

    } else {
        if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
            return NGX_ERROR;
        }

        path.len = val.len;
        path.data = ngx_pnalloc(s->connection->pool, path.len + 1);
        if (path.data == NULL) {
            return NGX_ERROR;
        }

        ngx_memcpy(path.data, val.data, val.len);
        path.data[path.len] = '\0';

        if (ngx_get_full_name(s->connection->pool,
                              (ngx_str_t *) &ngx_cycle->prefix, &path)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    ngx_memzero(&of, sizeof(ngx_open_file_info_t));
    of.directio = NGX_OPEN_FILE_DIRECTIO_OFF;

    if (ngx_open_cached_file(NULL, &path, &of, s->connection->pool)
        != NGX_OK)
    {
        ngx_log_debug2(NGX_LOG_DEBUG_STREAM, s->connection->log, of.err,
                       "var %V: open \"%s\" failed",
                       &rule->func->name, path.data);
        return NGX_DECLINED;
    }

    if (of.is_dir) {
        ngx_log_debug2(NGX_LOG_DEBUG_STREAM, s->connection->log, 0,
                       "var %V: \"%s\" is a directory",
                       &rule->func->name, path.data);
        return NGX_DECLINED;
    }

    size = ngx_min(of.size, NGX_STREAM_VAR_FILE_MAX);

    p = ngx_pnalloc(s->connection->pool, size);
    if (p == NULL) {
        ngx_pool_run_cleanup_file(s->connection->pool, of.fd);
        return NGX_ERROR;
    }

    ngx_memzero(&file, sizeof(ngx_file_t));

    file.fd = of.fd;
    file.name = path;
    file.log = s->connection->log;

    n = ngx_read_file(&file, p, size, 0);
    ngx_pool_run_cleanup_file(s->connection->pool, of.fd);

    if (n == NGX_ERROR) {
        return NGX_ERROR;
    }

    v->len = n;
    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_case_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_str_t                    val;
    ngx_uint_t                   i;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    v->len = val.len;

    if (v->len == 0) {
        v->data = (u_char *) "";
        return NGX_OK;
    }

    v->data = ngx_pnalloc(s->connection->pool, v->len);
    if (v->data == NULL) {
        return NGX_ERROR;
    }

    if (rule->func->type == NGX_STREAM_VAR_FUNC_UPPER) {
        for (i = 0; i < v->len; i++) {
            v->data[i] = ngx_toupper(val.data[i]);
        }

    } else {
        for (i = 0; i < v->len; i++) {
            v->data[i] = ngx_tolower(val.data[i]);
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_initcap_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                       c;
    ngx_str_t                    val;
    ngx_uint_t                   i, in_word;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    v->len = val.len;

    if (v->len == 0) {
        v->data = (u_char *) "";
        return NGX_OK;
    }

    v->data = ngx_pnalloc(s->connection->pool, v->len);
    if (v->data == NULL) {
        return NGX_ERROR;
    }

    in_word = 0;

    for (i = 0; i < v->len; i++) {
        c = val.data[i];

        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9'))
        {
            if (in_word) {
                v->data[i] = ngx_tolower(c);

            } else {
                v->data[i] = ngx_toupper(c);
                in_word = 1;
            }

        } else {
            v->data[i] = c;
            in_word = 0;
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_trim_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *start, *end;
    ngx_str_t                    val, trim;
    ngx_uint_t                   trim_left, trim_right;
    ngx_stream_complex_value_t  *args;

    switch (rule->func->type) {

    case NGX_STREAM_VAR_FUNC_TRIM:
        trim_left = 1;
        trim_right = 1;
        break;

    case NGX_STREAM_VAR_FUNC_LTRIM:
        trim_left = 1;
        trim_right = 0;
        break;

    case NGX_STREAM_VAR_FUNC_RTRIM:
        trim_left = 0;
        trim_right = 1;
        break;

    default:
        return NGX_ERROR;
    }

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (val.len == 0) {
        v->len = 0;
        v->data = (u_char *) "";
        return NGX_OK;
    }

    start = val.data;
    end = val.data + val.len - 1;

    if (rule->args->nelts == 2) {
        if (ngx_stream_complex_value(s, &args[1], &trim) != NGX_OK) {
            return NGX_ERROR;
        }

        if (trim.len != 1) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: invalid trim character",
                          &rule->func->name);
            return NGX_ERROR;
        }

        if (trim_left) {
            while (start <= end && *start == trim.data[0]) {
                start++;
            }
        }

        if (trim_right) {
            while (end >= start && *end == trim.data[0]) {
                end--;
            }
        }

    } else {
        if (trim_left) {
            while (start <= end && ngx_stream_var_isspace(*start)) {
                start++;
            }
        }

        if (trim_right) {
            while (end >= start && ngx_stream_var_isspace(*end)) {
                end--;
            }
        }
    }

    v->data = start;
    v->len = (end >= start) ? (size_t) (end - start + 1) : 0;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_reverse_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p, *q;
    ngx_str_t                    val;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    v->len = val.len;

    if (v->len == 0) {
        v->data = (u_char *) "";
        return NGX_OK;
    }

    v->data = ngx_pnalloc(s->connection->pool, v->len);
    if (v->data == NULL) {
        return NGX_ERROR;
    }

    /* Reverse the string */

    p = v->data;
    q = val.data + val.len;

    while (q > val.data) {
        *p++ = *--q;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_position_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p, *found;
    ngx_int_t                    pos;
    ngx_str_t                    val, needle;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK
        || ngx_stream_complex_value(s, &args[1], &needle) != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* Empty substring is found at position 1 */

    if (needle.len == 0) {
        pos = 1;
        goto format_position;
    }

    /* Non-empty substring not found in empty string */

    if (val.len == 0 || needle.len > val.len) {
        pos = 0;
        goto format_position;
    }

    /* Search for substring */

    if (rule->ignore_case) {
        found = ngx_strlcasestrn(val.data, val.data + val.len,
                                 needle.data, needle.len - 1);

    } else {
        found = ngx_stream_var_helper_strlstrn(val.data, val.data + val.len,
                                               needle.data, needle.len - 1);
    }

    if (found != NULL) {
        pos = (ngx_int_t) (found - val.data) + 1;

    } else {
        pos = 0;
    }

format_position:

    p = ngx_pnalloc(s->connection->pool, NGX_INT_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_sprintf(p, "%i", pos) - p;
    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_repeat_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    size_t                       len;
    u_char                      *p;
    ngx_int_t                    n;
    ngx_str_t                    val, count;
    ngx_uint_t                   i;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK
        || ngx_stream_complex_value(s, &args[1], &count) != NGX_OK)
    {
        return NGX_ERROR;
    }

    n = ngx_atoi(count.data, count.len);
    if (n == NGX_ERROR) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid repeat count \"%V\"",
                      &rule->func->name, &count);
        return NGX_ERROR;
    }

    if (n == 0 || val.len == 0) {
        v->len = 0;
        v->data = (u_char *) "";
        return NGX_OK;
    }

    if ((size_t) n > NGX_STREAM_VAR_MAX_LEN / val.len) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: repeat result too large",
                      &rule->func->name);
        return NGX_ERROR;
    }

    len = val.len * (size_t) n;

    p = ngx_pnalloc(s->connection->pool, len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    for (i = 0; i < (ngx_uint_t) n; i++) {
        ngx_memcpy(p + i * val.len, val.data, val.len);
    }

    v->len = len;
    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_substr_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_int_t                    start, len;
    ngx_str_t                    val, start_arg, length_arg;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK
        || ngx_stream_complex_value(s, &args[1], &start_arg) != NGX_OK)
    {
        return NGX_ERROR;
    }

    start = ngx_atoi(start_arg.data, start_arg.len);
    if (start == NGX_ERROR) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid start \"%V\"",
                      &rule->func->name, &start_arg);
        return NGX_ERROR;
    }

    if ((ngx_uint_t) start >= val.len) {
        v->len = 0;
        v->data = (u_char *) "";
        return NGX_OK;
    }

    if (rule->args->nelts == 3
        && ngx_stream_complex_value(s, &args[2], &length_arg) == NGX_OK)
    {
        len = ngx_atoi(length_arg.data, length_arg.len);
        if (len == NGX_ERROR) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: invalid length \"%V\"",
                          &rule->func->name, &length_arg);
            return NGX_ERROR;
        }

        /* adjust len if it exceeds the remaining string length */

        if ((ngx_uint_t) (start + len) > val.len) {
            len = val.len - start;
        }

    } else {
        /* default len to the remaining string length */

        len = val.len - start;
    }

    v->len = len;
    v->data = val.data + start;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_replace_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    size_t                       count, new_len;
    u_char                      *p, *q;
    ngx_int_t                    rc;
    ngx_str_t                    val, search, replacement;
    ngx_uint_t                   i;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK
        || ngx_stream_complex_value(s, &args[1], &search) != NGX_OK
        || ngx_stream_complex_value(s, &args[2], &replacement) != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (search.len == 0) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: search string is empty",
                      &rule->func->name);
        return NGX_ERROR;
    }

    if (search.len > val.len) {
        v->len = val.len;
        v->data = val.data;
        return NGX_OK;
    }

    /* count occurrences */

    count = 0;
    p = val.data;

    for (i = 0; i <= val.len - search.len; /* void */ ) {
        if (rule->ignore_case) {
            rc = ngx_strncasecmp(p + i, search.data, search.len);

        } else {
            rc = ngx_strncmp(p + i, search.data, search.len);
        }

        if (rc == 0) {
            count++;
            i += search.len;

        } else {
            i++;
        }
    }

    /* no replacements needed */

    if (count == 0) {
        v->len = val.len;
        v->data = val.data;
        return NGX_OK;
    }

    /* calculate new length */

    new_len = val.len - count * search.len;

    if (new_len > NGX_STREAM_VAR_MAX_LEN
        || replacement.len > (NGX_STREAM_VAR_MAX_LEN - new_len) / count)
    {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: replacement result too large",
                      &rule->func->name);
        return NGX_ERROR;
    }

    new_len += count * replacement.len;

    p = ngx_pnalloc(s->connection->pool, new_len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    /* perform replacement */

    q = p;
    i = 0;

    while (i < val.len) {
        if (i <= val.len - search.len) {
            if (rule->ignore_case) {
                rc = ngx_strncasecmp(val.data + i, search.data, search.len);

            } else {
                rc = ngx_strncmp(val.data + i, search.data, search.len);
            }

            if (rc == 0) {
                ngx_memcpy(q, replacement.data, replacement.len);
                q += replacement.len;
                i += search.len;
                continue;
            }
        }

        *q++ = val.data[i++];
    }

    v->len = q - p;
    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_tr_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    size_t                       i;
    u_char                      *p;
    ngx_str_t                    value, from, to;
    ngx_stream_complex_value_t  *args;
    u_char                       table[256];

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &value) != NGX_OK
        || ngx_stream_complex_value(s, &args[1], &from) != NGX_OK
        || ngx_stream_complex_value(s, &args[2], &to) != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (from.len != to.len) {
        ngx_log_error(NGX_LOG_ERR, s->connection->log, 0,
                      "var tr character sets must have equal lengths");
        return NGX_ERROR;
    }

    if (value.len == 0 || from.len == 0) {
        v->len = value.len;
        v->data = value.data;
        return NGX_OK;
    }

    for (i = 0; i < sizeof(table); i++) {
        table[i] = (u_char) i;
    }

    for (i = 0; i < from.len; i++) {
        table[from.data[i]] = to.data[i];
    }

    p = ngx_pnalloc(s->connection->pool, value.len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    for (i = 0; i < value.len; i++) {
        p[i] = table[value.data[i]];
    }

    v->len = value.len;
    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_extract_param_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p, *boundary, *last;
    u_char                       separator_char, delimiter_char;
    ngx_str_t                    name, val, separator, delimiter;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    while (val.len && ngx_stream_var_isspace(val.data[0])) {
        val.data++;
        val.len--;
    }

    while (val.len && ngx_stream_var_isspace(val.data[val.len - 1])) {
        val.len--;
    }

    if (val.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

    if (ngx_stream_complex_value(s, &args[1], &separator) != NGX_OK) {
        return NGX_ERROR;
    }

    if (separator.len != 1) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid separator \"%V\"",
                      &rule->func->name, &separator);
        v->not_found = 1;
        return NGX_OK;
    }

    if (ngx_stream_complex_value(s, &args[2], &delimiter) != NGX_OK) {
        return NGX_ERROR;
    }

    if (delimiter.len != 1) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid delimiter \"%V\"",
                      &rule->func->name, &delimiter);
        v->not_found = 1;
        return NGX_OK;
    }

    if (ngx_stream_complex_value(s, &args[3], &name) != NGX_OK) {
        return NGX_ERROR;
    }

    while (name.len && ngx_stream_var_isspace(name.data[0])) {
        name.data++;
        name.len--;
    }

    while (name.len && ngx_stream_var_isspace(name.data[name.len - 1])) {
        name.len--;
    }

    if (name.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

    separator_char = separator.data[0];
    delimiter_char = delimiter.data[0];

    p = val.data;
    last = p + val.len;

    for ( /* void */ ; p < last; p++) {
        /* we need separator after name, so drop one char from last */

        if (rule->ignore_case) {
            p = ngx_strlcasestrn(p, last - 1, name.data, name.len - 1);

        } else {
            p = ngx_stream_var_helper_strlstrn(p, last - 1, name.data,
                                               name.len - 1);
        }

        if (p == NULL) {
            v->not_found = 1;
            return NGX_OK;
        }

        if (*(p + name.len) != delimiter_char) {
            continue;
        }

        if (p > val.data) {
            boundary = p - 1;

            while (boundary > val.data && *boundary == ' ') {
                boundary--;
            }

            if (*boundary != separator_char) {
                continue;
            }
        }

        p += name.len + 1;

        boundary = ngx_strlchr(p, last, separator_char);

        if (boundary != NULL) {
            last = boundary;
        }

        while (p < last && *p == ' ') {
            p++;
        }

        while (last > p && *(last - 1) == ' ') {
            last--;
        }

        v->data = p;
        v->len = last - p;

        return NGX_OK;
    }

    v->not_found = 1;
    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_params_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    size_t                       len;
    u_char                      *p, *last, *eq, *next_sep;
    u_char                      *result, *dst;
    ngx_str_t                    val;
    ngx_str_t                   *key_elts;
    ngx_str_t                    key;
    ngx_uint_t                   j, found, first, keep;
    ngx_stream_complex_value_t  *args;

    if (rule->func->type == NGX_STREAM_VAR_FUNC_KEEP_PARAMS) {
        keep = 1;

    } else {
        keep = 0;
    }

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    /* Evaluate all args */

    key_elts = ngx_palloc(s->connection->pool,
                          rule->args->nelts * sizeof(ngx_str_t));
    if (key_elts == NULL) {
        return NGX_ERROR;
    }

    for (j = 0; j < rule->args->nelts; j++) {
        if (ngx_stream_complex_value(s, &args[j], &key_elts[j]) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    /* separator and delimiter are required */

    if (key_elts[1].len != 1) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid separator \"%V\"",
                      &rule->func->name, &key_elts[1]);
        goto return_original;
    }

    if (key_elts[2].len != 1) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid delimiter \"%V\"",
                      &rule->func->name, &key_elts[2]);
        goto return_original;
    }

    if (val.len == 0) {
        goto return_original;
    }

    /* First pass: calculate result length */

    len = 0;
    first = 1;
    p = val.data;
    last = val.data + val.len;

    while (p < last) {
        /* Find next separator */

        next_sep = ngx_strlchr(p, last, key_elts[1].data[0]);
        if (next_sep == NULL) {
            next_sep = last;
        }

        /* Skip empty segments */

        if (p == next_sep) {
            p = next_sep + 1;
            continue;
        }

        /* Find delimiter in this segment */

        eq = ngx_strlchr(p, next_sep, key_elts[2].data[0]);

        /* Extract param name (trim spaces) */

        key.data = p;
        if (eq == NULL) {
            key.len = next_sep - p;

        } else {
            key.len = eq - p;
        }

        while (key.len && ngx_stream_var_isspace(key.data[0])) {
            key.data++;
            key.len--;
        }

        while (key.len && ngx_stream_var_isspace(key.data[key.len - 1])) {
            key.len--;
        }

        if (key.len == 0) {
            p = next_sep + 1;
            continue;
        }

        /* Check if key is in the list */

        found = 0;
        for (j = 3; j < rule->args->nelts; j++) {
            if (key.len == key_elts[j].len) {
                if (rule->ignore_case) {
                    if (ngx_strncasecmp(key.data, key_elts[j].data, key.len)
                        == 0)
                    {
                        found = 1;
                        break;
                    }

                } else {
                    if (ngx_strncmp(key.data, key_elts[j].data, key.len)
                        == 0)
                    {
                        found = 1;
                        break;
                    }
                }
            }
        }

        if ((keep && found) || (!keep && !found)) {
            if (!first) {
                len += 1;  /* separator */
            }

            len += next_sep - p;
            first = 0;
        }

        if (next_sep == last) {
            break;
        }

        p = next_sep + 1;
    }

    if (first) {
        /* No params matched */

        v->len = 0;
        v->data = (u_char *) "";
        return NGX_OK;
    }

    /* Second pass: build result */

    result = ngx_pnalloc(s->connection->pool, len);
    if (result == NULL) {
        return NGX_ERROR;
    }

    dst = result;
    first = 1;
    p = val.data;
    last = val.data + val.len;

    while (p < last) {
        next_sep = ngx_strlchr(p, last, key_elts[1].data[0]);
        if (next_sep == NULL) {
            next_sep = last;
        }

        if (p == next_sep) {
            p = next_sep + 1;
            continue;
        }

        eq = ngx_strlchr(p, next_sep, key_elts[2].data[0]);

        key.data = p;
        if (eq == NULL) {
            key.len = next_sep - p;

        } else {
            key.len = eq - p;
        }

        while (key.len && ngx_stream_var_isspace(key.data[0])) {
            key.data++;
            key.len--;
        }

        while (key.len && ngx_stream_var_isspace(key.data[key.len - 1])) {
            key.len--;
        }

        if (key.len == 0) {
            p = next_sep + 1;
            continue;
        }

        found = 0;
        for (j = 3; j < rule->args->nelts; j++) {
            if (key.len == key_elts[j].len) {
                if (rule->ignore_case) {
                    if (ngx_strncasecmp(key.data, key_elts[j].data, key.len)
                        == 0)
                    {
                        found = 1;
                        break;
                    }

                } else {
                    if (ngx_strncmp(key.data, key_elts[j].data, key.len)
                        == 0)
                    {
                        found = 1;
                        break;
                    }
                }
            }
        }

        if ((keep && found) || (!keep && !found)) {
            if (!first) {
                *dst++ = key_elts[1].data[0];
            }

            ngx_memcpy(dst, p, next_sep - p);
            dst += next_sep - p;
            first = 0;
        }

        if (next_sep == last) {
            break;
        }

        p = next_sep + 1;
    }

    v->len = dst - result;
    v->data = result;

    return NGX_OK;

return_original:

    v->len = val.len;
    v->data = val.data;

    return NGX_OK;
}


#if (nginx_version >= 1031005)

static ngx_int_t
ngx_stream_var_json_parse_path(ngx_pool_t *pool,
    ngx_stream_var_json_node_t *root, ngx_str_t *path)
{
    u_char                      *p, *last, *start, *dst;
    ngx_int_t                    index;

#if (nginx_version >= 1031008)
    ngx_str_t                    key;
#endif

    ngx_stream_var_json_seg_t    seg;
    ngx_stream_var_json_node_t  *node;
    enum {
        sw_start = 0,
        sw_key,
        sw_dot,
        sw_bracket,
        sw_index,
        sw_quoted,
        sw_quoted_escape,
        sw_quoted_close,
        sw_after_bracket
    } state;

    if (path->len == 0) {
        return NGX_ABORT;
    }

    node = root;
    start = NULL;

    last = path->data + path->len;
    state = sw_start;

    for (p = path->data; p < last; p++) {
        switch (state) {

        case sw_start:

            if (*p == '[') {
                state = sw_bracket;
                break;
            }

            if (*p == '.' || *p == '$') {
                goto invalid;
            }

            start = p;
            state = sw_key;
            break;

        case sw_key:

            if (*p == '.' || *p == '[') {
                seg.is_index = 0;
                seg.key.data = start;
                seg.key.len = p - start;
                seg.index = 0;

                node = ngx_stream_var_json_child(pool, node, &seg);
                if (node == NULL) {
                    return NGX_ERROR;
                }

                state = (*p == '.') ? sw_dot : sw_bracket;
            }

            break;

        case sw_dot:

            if (*p == '.' || *p == '[' || *p == '$') {
                goto invalid;
            }

            start = p;
            state = sw_key;
            break;

        case sw_bracket:

            if (*p == '"') {
                start = p + 1;
                state = sw_quoted;
                break;
            }

            if (*p >= '0' && *p <= '9') {
                start = p;
                state = sw_index;
                break;
            }

            goto invalid;

        case sw_index:

            if (*p >= '0' && *p <= '9') {
                break;
            }

            if (*p != ']') {
                goto invalid;
            }

            index = ngx_atoi(start, p - start);
            if (index == NGX_ERROR
                || (ngx_uint_t) index > NGX_MAX_INT32_VALUE)
            {
                goto invalid;
            }

            seg.is_index = 1;
            seg.index = index;
            ngx_str_null(&seg.key);

            node = ngx_stream_var_json_child(pool, node, &seg);
            if (node == NULL) {
                return NGX_ERROR;
            }

            state = sw_after_bracket;
            break;

        case sw_quoted:

            if (*p == '\\') {
                state = sw_quoted_escape;
                break;
            }

            if (*p == '"') {
                dst = ngx_pnalloc(pool, (size_t) (p - start));
                if (dst == NULL) {
                    return NGX_ERROR;
                }

#if (nginx_version < 1031008)
                ngx_memcpy(dst, start, p - start);
#endif

                seg.is_index = 0;
                seg.key.data = dst;
                seg.key.len = p - start;
                seg.index = 0;

#if (nginx_version >= 1031008)
                key.data = start;
                key.len = p - start;

                if (ngx_json_unescape_string(&seg.key, &key) != NGX_OK) {
#else
                if (ngx_json_unescape_string(&seg.key) != NGX_OK) {
#endif
                    goto invalid;
                }

                node = ngx_stream_var_json_child(pool, node, &seg);
                if (node == NULL) {
                    return NGX_ERROR;
                }

                state = sw_quoted_close;
            }

            break;

        case sw_quoted_escape:

            state = sw_quoted;
            break;

        case sw_quoted_close:

            if (*p != ']') {
                goto invalid;
            }

            state = sw_after_bracket;
            break;

        case sw_after_bracket:

            if (*p == '.') {
                state = sw_dot;
                break;
            }

            if (*p == '[') {
                state = sw_bracket;
                break;
            }

            goto invalid;
        }
    }

    switch (state) {

    case sw_key:

        seg.is_index = 0;
        seg.key.data = start;
        seg.key.len = last - start;
        seg.index = 0;

        node = ngx_stream_var_json_child(pool, node, &seg);
        if (node == NULL) {
            return NGX_ERROR;
        }

        break;

    case sw_after_bracket:
        break;

    default:
        goto invalid;
    }

    node->terminal = 1;

    return NGX_OK;

invalid:

    return NGX_ABORT;
}


static ngx_stream_var_json_node_t *
ngx_stream_var_json_child(ngx_pool_t *pool,
    ngx_stream_var_json_node_t *parent, ngx_stream_var_json_seg_t *seg)
{
    ngx_uint_t                   i;
    ngx_stream_var_json_seg_t   *cseg;
    ngx_stream_var_json_node_t  *child, *elts;

    if (parent->children != NULL) {
        elts = parent->children->elts;

        for (i = 0; i < parent->children->nelts; i++) {
            child = &elts[i];
            cseg = &child->seg;

            if (seg->is_index) {
                if (cseg->is_index && cseg->index == seg->index) {
                    return child;
                }

            } else {
                if (!cseg->is_index
                    && cseg->key.len == seg->key.len
                    && ngx_memcmp(cseg->key.data, seg->key.data, seg->key.len)
                       == 0)
                {
                    return child;
                }
            }
        }

    } else {
        parent->children = ngx_array_create(pool, 1,
                                            sizeof(ngx_stream_var_json_node_t));
        if (parent->children == NULL) {
            return NULL;
        }
    }

    child = ngx_array_push(parent->children);
    if (child == NULL) {
        return NULL;
    }

    ngx_memzero(child, sizeof(ngx_stream_var_json_node_t));

    child->seg = *seg;

    return child;
}


static ngx_int_t
ngx_stream_var_json_handler(ngx_json_ctx_t *ctx, ngx_json_event_e event,
    ngx_str_t *token)
{
    ngx_str_t                     slice;
    ngx_uint_t                    is_member;
    ngx_stream_var_json_node_t   *node;
    ngx_stream_var_json_frame_t  *top;
    ngx_stream_var_json_state_t  *state;

    state = ctx->data;

    top = NULL;
    if (state->stack.nelts) {
        top = (ngx_stream_var_json_frame_t *) state->stack.elts
              + state->stack.nelts - 1;
    }

    switch (event) {

    case NGX_JSON_OBJECT_OPEN:
    case NGX_JSON_ARRAY_OPEN:

        if (state->stack.nelts == 0) {
            ngx_str_null(&state->current_key);
            state->current_node = NULL;

            return ngx_stream_var_json_push(state, event, token->data,
                                            state->root);
        }

        is_member = (state->current_key.data != NULL);
        ngx_str_null(&state->current_key);

        if (is_member) {
            node = state->current_node;
            state->current_node = NULL;

        } else {
            node = ngx_stream_var_json_lookup_index(top->node, top->index);

            ngx_stream_var_json_inc_index(state);

            if (node == NULL) {
                return NGX_JSON_SKIP;
            }
        }

        return ngx_stream_var_json_push(state, event, token->data, node);

    case NGX_JSON_OBJECT_CLOSE:
    case NGX_JSON_ARRAY_CLOSE:

        if (top != NULL) {
            if (top->node->terminal) {
                slice.data = top->start;
                slice.len = token->data - top->start + 1;

                ngx_stream_var_json_store(state, &slice, 0, 1);
            }

            state->stack.nelts--;
        }

        break;

    case NGX_JSON_KEY:
#if (nginx_version >= 1031008)
    case NGX_JSON_KEY_ESCAPED:

        if (event == NGX_JSON_KEY) {
#else
        if (ngx_strlchr(token->data, token->data + token->len, '\\') == NULL) {
#endif
            state->current_key = *token;

        } else {
#if (nginx_version >= 1031008)
            state->current_key.data = ngx_pnalloc(ctx->pool, token->len);
#else
            state->current_key.data = ngx_pstrdup(ctx->pool, token);
#endif
            if (state->current_key.data == NULL) {
                return NGX_ERROR;
            }

            state->current_key.len = token->len;

#if (nginx_version >= 1031008)
            if (ngx_json_unescape_string(&state->current_key, token)
                != NGX_OK)
            {
#else
            if (ngx_json_unescape_string(&state->current_key) != NGX_OK) {
#endif
                return NGX_ERROR;
            }
        }

        node = ngx_stream_var_json_lookup_key(state, top->node,
                                              &state->current_key);
        if (node == NULL) {
            ngx_str_null(&state->current_key);
            state->current_node = NULL;
            return NGX_JSON_SKIP;
        }

        state->current_node = node;

        break;

    case NGX_JSON_VALUE_STRING:
#if (nginx_version >= 1031008)
    case NGX_JSON_VALUE_STRING_ESCAPED:
#endif
    case NGX_JSON_VALUE_NUMBER:
    case NGX_JSON_VALUE_BOOL:
    case NGX_JSON_VALUE_NULL:

        if (top == NULL) {
            ngx_str_null(&state->current_key);
            state->current_node = NULL;
            break;
        }

        is_member = (state->current_key.data != NULL);
        ngx_str_null(&state->current_key);

        if (is_member) {
            node = state->current_node;
            state->current_node = NULL;

        } else {
            node = ngx_stream_var_json_lookup_index(top->node, top->index);

            ngx_stream_var_json_inc_index(state);
        }

        if (node != NULL && node->terminal) {
#if (nginx_version >= 1031008)
            ngx_stream_var_json_store(state, token,
                                      event == NGX_JSON_VALUE_STRING_ESCAPED,
                                      0);
#else
            ngx_stream_var_json_store(state, token,
                                      event == NGX_JSON_VALUE_STRING, 0);
#endif
        }

        break;
    }

    return NGX_OK;
}


static void
ngx_stream_var_json_inc_index(ngx_stream_var_json_state_t *state)
{
    ngx_stream_var_json_frame_t  *top;

    if (state->stack.nelts == 0) {
        return;
    }

    top = state->stack.elts;
    top += state->stack.nelts - 1;

    if (top->is_array) {
        top->index++;
    }
}


static ngx_stream_var_json_node_t *
ngx_stream_var_json_lookup_key(ngx_stream_var_json_state_t *state,
    ngx_stream_var_json_node_t *parent, ngx_str_t *key)
{
    ngx_int_t                    rc;
    ngx_uint_t                   i;
    ngx_stream_var_json_seg_t   *seg;
    ngx_stream_var_json_node_t  *child, *elts;

    if (parent->children == NULL) {
        return NULL;
    }

    elts = parent->children->elts;

    for (i = 0; i < parent->children->nelts; i++) {
        child = &elts[i];
        seg = &child->seg;

        if (seg->is_index || seg->key.len != key->len) {
            continue;
        }

        if (state->ignore_case) {
            rc = ngx_strncasecmp(seg->key.data, key->data, key->len);

        } else {
            rc = ngx_memcmp(seg->key.data, key->data, key->len);
        }

        if (rc == 0) {
            return child;
        }
    }

    return NULL;
}


static ngx_stream_var_json_node_t *
ngx_stream_var_json_lookup_index(ngx_stream_var_json_node_t *parent,
    ngx_uint_t index)
{
    ngx_uint_t                   i;
    ngx_stream_var_json_seg_t   *seg;
    ngx_stream_var_json_node_t  *child, *elts;

    if (parent->children == NULL) {
        return NULL;
    }

    elts = parent->children->elts;

    for (i = 0; i < parent->children->nelts; i++) {
        child = &elts[i];
        seg = &child->seg;

        if (seg->is_index && seg->index == index) {
            return child;
        }
    }

    return NULL;
}


static void
ngx_stream_var_json_store(ngx_stream_var_json_state_t *state, ngx_str_t *value,
    ngx_uint_t unescape, ngx_uint_t compact)
{
    state->value = *value;
    state->found = 1;
    state->unescape = unescape;
    state->compact = compact;
}


static ngx_int_t
ngx_stream_var_json_push(ngx_stream_var_json_state_t *state,
    ngx_json_event_e event, u_char *start, ngx_stream_var_json_node_t *node)
{
    ngx_stream_var_json_frame_t  *frame;

    frame = ngx_array_push(&state->stack);
    if (frame == NULL) {
        return NGX_ERROR;
    }

    frame->index = 0;
    frame->start = start;
    frame->is_array = (event == NGX_JSON_ARRAY_OPEN);
    frame->node = node;

    return NGX_OK;
}


static u_char *
ngx_stream_var_json_compact(u_char *dst, ngx_str_t *src)
{
    u_char     *p, *last;
    ngx_uint_t  escaped, quoted;

    escaped = 0;
    quoted = 0;
    last = src->data + src->len;

    for (p = src->data; p < last; p++) {
        if (quoted) {
            *dst++ = *p;

            if (escaped) {
                escaped = 0;

            } else if (*p == '\\') {
                escaped = 1;

            } else if (*p == '"') {
                quoted = 0;
            }

            continue;
        }

        if (*p == '"') {
            quoted = 1;
            *dst++ = *p;

        } else if (!ngx_stream_var_isspace(*p)) {
            *dst++ = *p;
        }
    }

    return dst;
}


static ngx_int_t
ngx_stream_var_extract_json_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p;
    ngx_int_t                    rc;
    ngx_str_t                    val, path, result;
    ngx_json_ctx_t               ctx;
    ngx_stream_complex_value_t  *args;
    ngx_stream_var_json_node_t  *root;
    ngx_stream_var_json_state_t  state;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    while (val.len && ngx_stream_var_isspace(val.data[0])) {
        val.data++;
        val.len--;
    }

    while (val.len && ngx_stream_var_isspace(val.data[val.len - 1])) {
        val.len--;
    }

    if (val.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

    if (ngx_stream_complex_value(s, &args[1], &path) != NGX_OK) {
        return NGX_ERROR;
    }

    root = rule->u.json.root;

    if (root != NULL) {
        rc = rule->u.json.invalid ? NGX_ABORT : NGX_OK;

    } else {
        root = ngx_pcalloc(s->connection->pool,
                           sizeof(ngx_stream_var_json_node_t));
        if (root == NULL) {
            return NGX_ERROR;
        }

        rc = ngx_stream_var_json_parse_path(s->connection->pool, root, &path);
    }

    if (rc == NGX_ABORT) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid JSON path \"%V\"",
                      &rule->func->name, &path);
        return NGX_ERROR;
    }

    if (rc != NGX_OK) {
        goto failed;
    }

    ngx_memzero(&state, sizeof(ngx_stream_var_json_state_t));

    state.root = root;
    state.ignore_case = rule->ignore_case;

    if (ngx_array_init(&state.stack, s->connection->pool, 8,
                       sizeof(ngx_stream_var_json_frame_t))
        != NGX_OK)
    {
        goto failed;
    }

    ngx_json_ctx_init(&ctx, s->connection->pool);

    ctx.handler = ngx_stream_var_json_handler;
    ctx.data = &state;

    rc = ngx_json_parse_ctx(&ctx, val.data, val.len);

    if (rc == NGX_DECLINED) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: input is not valid JSON",
                      &rule->func->name);
        return NGX_ERROR;
    }

    if (rc != NGX_OK) {
        goto failed;
    }

    if (!state.found) {
        v->not_found = 1;
        return NGX_OK;
    }

    if (state.value.len == 0) {
        v->len = 0;
        v->data = (u_char *) "";
        return NGX_OK;
    }

    result.data = ngx_pnalloc(s->connection->pool, state.value.len);
    if (result.data == NULL) {
        goto failed;
    }

    if (state.compact) {
        p = ngx_stream_var_json_compact(result.data, &state.value);
        result.len = p - result.data;

#if (nginx_version >= 1031008)
    } else if (state.unescape) {
        result.len = state.value.len;

        if (ngx_json_unescape_string(&result, &state.value) != NGX_OK) {
            goto failed;
        }

#endif
    } else {
        ngx_memcpy(result.data, state.value.data, state.value.len);
        result.len = state.value.len;
    }

#if (nginx_version < 1031008)
    if (state.unescape && ngx_json_unescape_string(&result) != NGX_OK) {
        goto failed;
    }
#endif

    v->len = result.len;
    v->data = result.data;

    return NGX_OK;

failed:

    ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                  "var %V: failed to extract JSON value",
                  &rule->func->name);

    return NGX_ERROR;
}


#elif (NGX_CJSON)

static ngx_int_t
ngx_stream_var_json_object_item(ngx_pool_t *pool, cJSON **current,
    u_char *data, size_t len, ngx_uint_t quoted, ngx_uint_t ignore_case)
{
    char    *name;
    cJSON   *key;
    u_char  *p;

    key = NULL;

    p = ngx_pnalloc(pool, len + 1);
    if (p == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(p, data, len);
    p[len] = '\0';

    if (quoted) {
        key = cJSON_Parse((char *) p);
        if (key == NULL || !cJSON_IsString(key)) {
            if (key != NULL) {
                cJSON_Delete(key);
            }

            return NGX_ABORT;
        }

        name = cJSON_GetStringValue(key);
        if (name == NULL) {
            cJSON_Delete(key);
            return NGX_ABORT;
        }

    } else {
        name = (char *) p;
    }

    if (!cJSON_IsObject(*current)) {
        if (key != NULL) {
            cJSON_Delete(key);
        }

        return NGX_DECLINED;
    }

    if (ignore_case) {
        *current = cJSON_GetObjectItem(*current, name);

    } else {
        *current = cJSON_GetObjectItemCaseSensitive(*current, name);
    }

    if (key != NULL) {
        cJSON_Delete(key);
    }

    return *current != NULL ? NGX_OK : NGX_DECLINED;
}


static ngx_int_t
ngx_stream_var_json_path(ngx_pool_t *pool, cJSON **current, ngx_str_t *path,
    ngx_uint_t ignore_case)
{
    u_char    *p, *last, *start;
    ngx_int_t  index, rc;

    if (path->len == 0) {
        return NGX_ABORT;
    }

    p = path->data;
    last = p + path->len;

    while (p < last) {
        if (*p == '[') {
            p++;

            if (p == last) {
                return NGX_ABORT;
            }

            if (*p == '"') {
                start = p++;

                for ( ;; ) {
                    if (p == last) {
                        return NGX_ABORT;
                    }

                    if (*p == '\\') {
                        if (++p == last) {
                            return NGX_ABORT;
                        }

                        p++;
                        continue;
                    }

                    if (*p != '"') {
                        p++;
                        continue;
                    }

                    p++;

                    if (p == last || *p != ']') {
                        return NGX_ABORT;
                    }

                    rc = ngx_stream_var_json_object_item(pool, current, start,
                                                         p - start, 1,
                                                         ignore_case);
                    p++;
                    break;
                }

            } else {
                start = p;

                while (p < last && *p >= '0' && *p <= '9') {
                    p++;
                }

                if (p == start || p == last || *p != ']') {
                    return NGX_ABORT;
                }

                index = ngx_atoi(start, p - start);
                if (index == NGX_ERROR
                    || (ngx_uint_t) index > NGX_MAX_INT32_VALUE)
                {
                    return NGX_ABORT;
                }

                if (!cJSON_IsArray(*current)) {
                    return NGX_DECLINED;
                }

                *current = cJSON_GetArrayItem(*current, (int) index);
                if (*current == NULL) {
                    return NGX_DECLINED;
                }

                p++;
                rc = NGX_OK;
            }

        } else {
            if (*p == '.' || *p == '$') {
                return NGX_ABORT;
            }

            start = p;

            while (p < last && *p != '.' && *p != '[') {
                p++;
            }

            rc = ngx_stream_var_json_object_item(pool, current, start,
                                                 p - start, 0, ignore_case);
        }

        if (rc != NGX_OK) {
            return rc;
        }

        if (p == last) {
            return NGX_OK;
        }

        if (*p == '.') {
            p++;

            if (p == last || *p == '.' || *p == '[' || *p == '$') {
                return NGX_ABORT;
            }

            continue;
        }

        if (*p != '[') {
            return NGX_ABORT;
        }
    }

    return NGX_ABORT;
}


static ngx_int_t
ngx_stream_var_extract_json_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    char                        *text;
    cJSON                       *json, *current;
    u_char                      *json_data, *result;
    ngx_int_t                    rc;
    ngx_str_t                    val, path;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    while (val.len && ngx_stream_var_isspace(val.data[0])) {
        val.data++;
        val.len--;
    }

    while (val.len && ngx_stream_var_isspace(val.data[val.len - 1])) {
        val.len--;
    }

    if (val.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

    json_data = ngx_pnalloc(s->connection->pool, val.len + 1);
    if (json_data == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(json_data, val.data, val.len);
    json_data[val.len] = '\0';

    json = cJSON_Parse((char *) json_data);
    if (json == NULL) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: input is not valid JSON",
                      &rule->func->name);
        return NGX_ERROR;
    }

    current = json;

    if (ngx_stream_complex_value(s, &args[1], &path) != NGX_OK) {
        goto failed;
    }

    rc = ngx_stream_var_json_path(s->connection->pool, &current, &path,
                                  rule->ignore_case);

    if (rc == NGX_DECLINED) {
        goto not_found;
    }

    if (rc == NGX_ABORT) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid JSON path \"%V\"",
                      &rule->func->name, &path);

        cJSON_Delete(json);

        return NGX_ERROR;
    }

    if (rc != NGX_OK) {
        goto failed;
    }

    /* extract the value based on type */

    if (cJSON_IsString(current)) {
        text = cJSON_GetStringValue(current);
        if (text == NULL) {
            goto not_found;
        }

        v->len = ngx_strlen(text);
        result = ngx_pnalloc(s->connection->pool, v->len);
        if (result == NULL) {
            goto failed;
        }

        ngx_memcpy(result, text, v->len);
        v->data = result;

    } else if (cJSON_IsBool(current)) {

        /* convert boolean to string */

        if (cJSON_IsTrue(current)) {
            v->len = 4;
            v->data = (u_char *) "true";

        } else {
            v->len = 5;
            v->data = (u_char *) "false";
        }

    } else if (cJSON_IsNull(current)) {

        /* null value */

        v->len = 4;
        v->data = (u_char *) "null";

    } else {

        /* for numbers, arrays, and objects */

        text = cJSON_PrintUnformatted(current);
        if (text == NULL) {
            goto failed;
        }

        v->len = ngx_strlen(text);

        result = ngx_pnalloc(s->connection->pool, v->len);
        if (result == NULL) {
            cJSON_free(text);
            goto failed;
        }

        ngx_memcpy(result, text, v->len);
        v->data = result;

        cJSON_free(text);
    }

    cJSON_Delete(json);

    return NGX_OK;

not_found:

    cJSON_Delete(json);

    v->not_found = 1;

    return NGX_OK;

failed:

    ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                  "var %V: failed to extract JSON value",
                  &rule->func->name);

    cJSON_Delete(json);

    return NGX_ERROR;
}

#endif


#if (NGX_PCRE)

static ngx_int_t
ngx_stream_var_regex_capture_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_int_t                    rc;
    ngx_str_t                    val, assignment;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    rc = ngx_stream_regex_exec(s, rule->u.re.regex, &val);

    if (rc == NGX_DECLINED) {
        v->len = 0;
        v->data = (u_char *) "";
        return NGX_OK;
    }

    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: regex match failed",
                      &rule->func->name);
        return NGX_ERROR;
    }

    if (ngx_stream_complex_value(s, &args[1], &assignment) != NGX_OK) {
        return NGX_ERROR;
    }

    v->len = assignment.len;
    v->data = assignment.data;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_regex_sub_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    size_t                       start, end, len;
    u_char                      *p;
    ngx_int_t                    rc, capture_start, capture_end;
    ngx_str_t                    val, replacement;
    ngx_stream_complex_value_t  *args;
    ngx_stream_var_regex_exec_t  ctx;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_stream_var_helper_regex_init(s, &ctx) != NGX_OK) {
        return NGX_ERROR;
    }

    rc = ngx_stream_var_helper_regex_exec(s, rule->u.re.regex, &val, 0, &ctx);

    if (rc == NGX_DECLINED) {
        ngx_stream_var_helper_regex_cleanup(&ctx);
        v->len = val.len;
        v->data = val.data;
        return NGX_OK;
    }

    if (rc != NGX_OK) {
        ngx_stream_var_helper_regex_cleanup(&ctx);
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: regex substitution failed",
                      &rule->func->name);
        return NGX_ERROR;
    }

    /* ensure captures are available */

    if (s->ncaptures < 2) {
        ngx_stream_var_helper_regex_cleanup(&ctx);
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: insufficient captures",
                      &rule->func->name);
        return NGX_ERROR;
    }

    capture_start = s->captures[0];
    capture_end = s->captures[1];

    if (capture_start < 0 || capture_end < capture_start
        || (size_t) capture_end > val.len)
    {
        ngx_stream_var_helper_regex_cleanup(&ctx);
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid capture offsets",
                      &rule->func->name);
        return NGX_ERROR;
    }

    if (ngx_stream_complex_value(s, &args[1], &replacement) != NGX_OK) {
        ngx_stream_var_helper_regex_cleanup(&ctx);
        return NGX_ERROR;
    }

    ngx_stream_var_helper_regex_cleanup(&ctx);

    start = capture_start;
    end = capture_end;

    len = val.len - (end - start);

    if (len > NGX_STREAM_VAR_MAX_LEN
        || replacement.len > NGX_STREAM_VAR_MAX_LEN - len)
    {
        return NGX_ERROR;
    }

    len += replacement.len;

    if (len == 0) {
        v->len = 0;
        v->data = (u_char *) "";
        return NGX_OK;
    }

    p = ngx_pnalloc(s->connection->pool, len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->data = p;

    p = ngx_cpymem(p, val.data, start);
    p = ngx_cpymem(p, replacement.data, replacement.len);
    p = ngx_cpymem(p, val.data + end, val.len - end);

    v->len = p - v->data;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_regex_gsub_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    size_t                       copy_offset, end, search_offset;
    size_t                       start, total;
    u_char                      *p;
    ngx_int_t                    rc, capture_start, capture_end;
    ngx_str_t                   *part;
    ngx_str_t                    val, replacement;
    ngx_uint_t                   i, matched;
    ngx_array_t                  parts;
    ngx_stream_complex_value_t  *args;
    ngx_stream_var_regex_exec_t  ctx;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_array_init(&parts, s->connection->pool, 8, sizeof(ngx_str_t))
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (ngx_stream_var_helper_regex_init(s, &ctx) != NGX_OK) {
        return NGX_ERROR;
    }

    copy_offset = 0;
    search_offset = 0;
    total = 0;
    matched = 0;

    for ( ;; ) {
        rc = ngx_stream_var_helper_regex_exec(s, rule->u.re.regex, &val,
                                              search_offset, &ctx);

        if (rc == NGX_DECLINED) {
            break;
        }

        if (rc != NGX_OK || s->ncaptures < 2) {
            goto failed;
        }

        capture_start = s->captures[0];
        capture_end = s->captures[1];

        if (capture_start < 0 || capture_end < capture_start
            || (size_t) capture_start < copy_offset
            || (size_t) capture_end > val.len)
        {
            goto failed;
        }

        start = capture_start;
        end = capture_end;

        if (ngx_stream_complex_value(s, &args[1], &replacement) != NGX_OK) {
            goto failed;
        }

        if (ngx_stream_var_helper_add_part(&parts, val.data + copy_offset,
                                           start - copy_offset, &total)
            != NGX_OK
            || ngx_stream_var_helper_add_part(&parts, replacement.data,
                                              replacement.len, &total)
               != NGX_OK)
        {
            goto failed;
        }

        matched = 1;
        copy_offset = end;
        search_offset = end;

        if (start == end) {
            if (search_offset == val.len) {
                break;
            }

            search_offset++;

            if (rule->u.re.utf8) {
                while (search_offset < val.len
                       && (val.data[search_offset] & 0xc0) == 0x80)
                {
                    search_offset++;
                }
            }
        }
    }

    ngx_stream_var_helper_regex_cleanup(&ctx);

    if (!matched) {
        v->len = val.len;
        v->data = val.data;
        return NGX_OK;
    }

    if (ngx_stream_var_helper_add_part(&parts, val.data + copy_offset,
                                       val.len - copy_offset, &total)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (total == 0) {
        v->len = 0;
        v->data = (u_char *) "";
        return NGX_OK;
    }

    p = ngx_pnalloc(s->connection->pool, total);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->data = p;
    part = parts.elts;

    for (i = 0; i < parts.nelts; i++) {
        p = ngx_cpymem(p, part[i].data, part[i].len);
    }

    v->len = total;

    return NGX_OK;

failed:

    ngx_stream_var_helper_regex_cleanup(&ctx);

    ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                  "var %V: regex substitution failed",
                  &rule->func->name);

    return NGX_ERROR;
}

#endif


static ngx_int_t
ngx_stream_var_abs_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_str_t                    val;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_stream_var_helper_check_str_is_num(val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (val.len > 0 && val.data[0] == '-') {
        val.data++;
        val.len--;
    }

    v->len = val.len;
    v->data = val.data;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_minmax_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_int_t                    fp_a, fp_b;
    ngx_str_t                    a, b, *result;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &a) != NGX_OK
        || ngx_stream_complex_value(s, &args[1], &b) != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (ngx_stream_var_helper_auto_atofp(a, b, &fp_a, &fp_b)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: failed to convert operands to fixed point",
                      &rule->func->name);
        return NGX_ERROR;
    }

    if (rule->func->type == NGX_STREAM_VAR_FUNC_MAX) {
        result = (fp_a >= fp_b) ? &a : &b;

    } else {
        result = (fp_a <= fp_b) ? &a : &b;
    }

    v->len = result->len;
    v->data = result->data;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_arith_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p;
    ngx_int_t                    a, b, n;
    ngx_str_t                    left, right;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &left) != NGX_OK
        || ngx_stream_complex_value(s, &args[1], &right) != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (ngx_stream_var_helper_auto_atoi(left, &a) != NGX_OK
        || ngx_stream_var_helper_auto_atoi(right, &b) != NGX_OK)
    {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid integer operand",
                      &rule->func->name);
        return NGX_ERROR;
    }

    switch (rule->func->type) {

    case NGX_STREAM_VAR_FUNC_ADD:
        if (b > 0 && a > NGX_MAX_INT_T_VALUE - b) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: integer overflow",
                          &rule->func->name);
            return NGX_ERROR;
        }

        if (b < 0
            && a < -NGX_MAX_INT_T_VALUE - b)
        {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: integer underflow",
                          &rule->func->name);
            return NGX_ERROR;
        }

        n = a + b;
        break;

    case NGX_STREAM_VAR_FUNC_SUB:
        if (b < 0 && a > NGX_MAX_INT_T_VALUE + b) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: integer overflow",
                          &rule->func->name);
            return NGX_ERROR;
        }

        if (b > 0
            && a < -NGX_MAX_INT_T_VALUE + b)
        {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: integer underflow",
                          &rule->func->name);
            return NGX_ERROR;
        }

        n = a - b;
        break;

    case NGX_STREAM_VAR_FUNC_MUL:
        if (a > 0) {
            if (b > 0
                && a > NGX_MAX_INT_T_VALUE / b)
            {
                ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                              "var %V: integer overflow",
                              &rule->func->name);
                return NGX_ERROR;
            }

            if (b < 0
                && b < -NGX_MAX_INT_T_VALUE / a)
            {
                ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                              "var %V: integer underflow",
                              &rule->func->name);
                return NGX_ERROR;
            }

        } else if (a < 0) {
            if (b > 0
                && a < -NGX_MAX_INT_T_VALUE / b)
            {
                ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                              "var %V: integer underflow",
                              &rule->func->name);
                return NGX_ERROR;
            }

            if (b < 0
                && a < NGX_MAX_INT_T_VALUE / b)
            {
                ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                              "var %V: integer overflow",
                              &rule->func->name);
                return NGX_ERROR;
            }
        }

        n = a * b;
        break;

    case NGX_STREAM_VAR_FUNC_DIV:
        if (b == 0) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: division by zero",
                          &rule->func->name);
            return NGX_ERROR;
        }

        n = a / b;
        break;

    case NGX_STREAM_VAR_FUNC_MOD:
        if (b == 0) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: modulo by zero",
                          &rule->func->name);
            return NGX_ERROR;
        }

        n = a % b;
        break;

    default:
        return NGX_ERROR;
    }

    p = ngx_pnalloc(s->connection->pool, NGX_INT_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_sprintf(p, "%i", n) - p;
    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_bitwise_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p;
    ngx_int_t                    a, b, n;
    ngx_str_t                    left, right;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &left) != NGX_OK
        || ngx_stream_complex_value(s, &args[1], &right) != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (ngx_stream_var_helper_auto_atoi(left, &a) != NGX_OK
        || ngx_stream_var_helper_auto_atoi(right, &b) != NGX_OK)
    {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid integer operand",
                      &rule->func->name);
        return NGX_ERROR;
    }

    switch (rule->func->type) {

    case NGX_STREAM_VAR_FUNC_BITWISE_AND:
        n = a & b;
        break;

    case NGX_STREAM_VAR_FUNC_BITWISE_OR:
        n = a | b;
        break;

    case NGX_STREAM_VAR_FUNC_BITWISE_XOR:
        n = a ^ b;
        break;

    default:
        return NGX_ERROR;
    }

    p = ngx_pnalloc(s->connection->pool, NGX_INT_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_sprintf(p, "%i", n) - p;
    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_bitwise_not_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p;
    ngx_int_t                    n;
    ngx_str_t                    val;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_stream_var_helper_auto_atoi(val, &n) != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid integer operand",
                      &rule->func->name);
        return NGX_ERROR;
    }

    p = ngx_pnalloc(s->connection->pool, NGX_INT_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_sprintf(p, "%i", ~n) - p;
    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_shift_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p;
    ngx_int_t                    n, bits;
    ngx_str_t                    val, shift;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK
        || ngx_stream_complex_value(s, &args[1], &shift) != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (ngx_stream_var_helper_auto_atoi(val, &n) != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid integer operand",
                      &rule->func->name);
        return NGX_ERROR;
    }

    bits = ngx_atoi(shift.data, shift.len);
    if (bits == NGX_ERROR) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid shift bits",
                      &rule->func->name);
        return NGX_ERROR;
    }

    if (bits >= (ngx_int_t) (sizeof(ngx_int_t) * 8)) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: shift bits too large",
                      &rule->func->name);
        return NGX_ERROR;
    }

    p = ngx_pnalloc(s->connection->pool, NGX_INT_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    switch (rule->func->type) {

    case NGX_STREAM_VAR_FUNC_LSHIFT:
        v->len = ngx_sprintf(p, "%i", n << bits) - p;
        break;

    case NGX_STREAM_VAR_FUNC_RSHIFT:
        v->len = ngx_sprintf(p, "%i", n >> bits) - p;
        break;

    case NGX_STREAM_VAR_FUNC_URSHIFT:
        v->len = ngx_sprintf(p, "%ui",
                             (ngx_uint_t) n >> bits)
                 - p;
        break;

    default:
        return NGX_ERROR;
    }

    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_round_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    size_t                       number_len, integer_len, fraction_len, extra;
    u_char                      *number, *result, *p;
    u_char                      *integer, *fraction;
    ngx_int_t                    precision, i, decimal_point;
    ngx_str_t                    val, precision_arg;
    ngx_uint_t                   is_negative, fraction_is_zero;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    precision = 0;

    if (rule->func->type == NGX_STREAM_VAR_FUNC_ROUND) {
        if (ngx_stream_complex_value(s, &args[1], &precision_arg) != NGX_OK) {
            return NGX_ERROR;
        }

        precision = ngx_atoi(precision_arg.data, precision_arg.len);
        if (precision < 0) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: invalid precision",
                          &rule->func->name);
            return NGX_ERROR;
        }
    }

    number = val.data;
    number_len = val.len;

    if (number_len == 0) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: input is empty",
                      &rule->func->name);
        return NGX_ERROR;
    }

    if (val.len > NGX_STREAM_VAR_MAX_LEN) {
        return NGX_ERROR;
    }

    is_negative = 0;

    if (number[0] == '-') {
        is_negative = 1;
        number++;
        number_len--;
    }

    if (number_len == 0 || number[0] == '.') {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid number format",
                      &rule->func->name);
        return NGX_ERROR;
    }

    decimal_point = -1;

    for (i = 0; i < (ngx_int_t) number_len; i++) {
        if (number[i] == '.') {
            if (decimal_point != -1) {
                ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                              "var %V: input contains multiple decimal points",
                              &rule->func->name);
                return NGX_ERROR;
            }

            decimal_point = i;

        } else if (number[i] < '0' || number[i] > '9') {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: input contains a non-numeric character",
                          &rule->func->name);
            return NGX_ERROR;
        }
    }

    if (decimal_point == -1) {
        integer_len = number_len;
        integer = number;
        fraction_len = 0;
        fraction = NULL;

    } else {
        if (decimal_point == (ngx_int_t) (number_len - 1)
            && rule->func->type != NGX_STREAM_VAR_FUNC_TRUNC)
        {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: input ends with a decimal point",
                          &rule->func->name);
            return NGX_ERROR;
        }

        integer_len = decimal_point;
        integer = number;
        fraction_len = number_len - decimal_point - 1;
        fraction = number + decimal_point + 1;
    }

    if (rule->func->type == NGX_STREAM_VAR_FUNC_TRUNC) {
        if (decimal_point == -1) {
            v->data = val.data;
            v->len = val.len;

        } else {
            v->data = val.data;
            v->len = (is_negative ? 1 : 0) + integer_len;
        }

        return NGX_OK;
    }

    if (rule->func->type == NGX_STREAM_VAR_FUNC_ROUND) {
        if (fraction_len == (size_t) precision) {
            v->data = val.data;
            v->len = val.len;
            return NGX_OK;
        }

        if (fraction_len > (size_t) precision && fraction[precision] < '5') {
            v->data = val.data;
            v->len = (is_negative ? 1 : 0) + integer_len
                     + (precision > 0 ? 1 + precision : 0);
            return NGX_OK;
        }

        if (fraction_len < (size_t) precision) {
            if (decimal_point == -1) {
                if (val.len >= NGX_STREAM_VAR_MAX_LEN
                    || (size_t) precision
                       > NGX_STREAM_VAR_MAX_LEN - val.len - 1)
                {
                    return NGX_ERROR;
                }

                extra = (size_t) precision + 1;

            } else {
                extra = (size_t) precision - fraction_len;
                if (extra > NGX_STREAM_VAR_MAX_LEN - val.len) {
                    return NGX_ERROR;
                }
            }

            i = (ngx_int_t) extra;
            result = ngx_palloc(s->connection->pool, val.len + i);
            if (result == NULL) {
                return NGX_ERROR;
            }

            p = ngx_cpymem(result, val.data, val.len);

            if (decimal_point == -1) {
                *p++ = '.';
            }

            ngx_memset(p, '0', precision - fraction_len);

            v->len = val.len + i;
            v->data = result;
            return NGX_OK;
        }

        result = ngx_palloc(s->connection->pool, val.len + 2);
        if (result == NULL) {
            return NGX_ERROR;
        }

        p = result + 1;

        if (is_negative) {
            *p++ = '-';
        }

        p = ngx_cpymem(p, integer, integer_len);

        if (precision > 0) {
            *p++ = '.';
            p = ngx_cpymem(p, fraction, precision);
        }

        i = p - result;
        p--;

        while (p > result) {
            if (*p == '.' || *p == '-') {
                p--;
                continue;
            }

            if (*p < '9') {
                (*p)++;
                if ((size_t) (i - 1) > NGX_STREAM_VAR_MAX_LEN) {
                    return NGX_ERROR;
                }

                v->data = result + 1;
                v->len = i - 1;
                return NGX_OK;
            }

            *p = '0';
            p--;
        }

        if (is_negative) {
            result[0] = result[1];
            result[1] = '1';
            if ((size_t) i > NGX_STREAM_VAR_MAX_LEN) {
                return NGX_ERROR;
            }

            v->data = result;
            v->len = i;

        } else {
            result[0] = '1';
            if ((size_t) i > NGX_STREAM_VAR_MAX_LEN) {
                return NGX_ERROR;
            }

            v->data = result;
            v->len = i;
        }

        return NGX_OK;
    }

    if (rule->func->type != NGX_STREAM_VAR_FUNC_FLOOR
        && rule->func->type != NGX_STREAM_VAR_FUNC_CEIL)
    {
        return NGX_ERROR;
    }

    if (fraction_len == 0) {
        v->data = val.data;
        v->len = val.len;
        return NGX_OK;
    }

    fraction_is_zero = 1;

    for (i = 0; i < (ngx_int_t) fraction_len; i++) {
        if (fraction[i] != '0') {
            fraction_is_zero = 0;
            break;
        }
    }

    if (fraction_is_zero
        || (rule->func->type == NGX_STREAM_VAR_FUNC_FLOOR && !is_negative)
        || (rule->func->type == NGX_STREAM_VAR_FUNC_CEIL && is_negative))
    {
        v->data = val.data;
        v->len = (is_negative ? 1 : 0) + integer_len;
        return NGX_OK;
    }

    result = ngx_palloc(s->connection->pool, val.len + 2);
    if (result == NULL) {
        return NGX_ERROR;
    }

    p = result + 1;

    if (is_negative) {
        *p++ = '-';
    }

    p = ngx_cpymem(p, integer, integer_len);
    i = p - result;
    p--;

    while (p > result + (is_negative ? 1 : 0)) {
        if (*p < '9') {
            (*p)++;
            if ((size_t) (i - 1) > NGX_STREAM_VAR_MAX_LEN) {
                return NGX_ERROR;
            }

            v->data = result + 1;
            v->len = i - 1;
            return NGX_OK;
        }

        *p = '0';
        p--;
    }

    if (is_negative) {
        result[0] = result[1];
        result[1] = '1';
        if ((size_t) i > NGX_STREAM_VAR_MAX_LEN) {
            return NGX_ERROR;
        }

        v->data = result;
        v->len = i;

    } else {
        result[0] = '1';
        if ((size_t) i > NGX_STREAM_VAR_MAX_LEN) {
            return NGX_ERROR;
        }

        v->data = result;
        v->len = i;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_rand_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p;
    uint64_t                     random_value;
    ngx_int_t                    start, end, n;
    ngx_int_t                    rc;
    ngx_str_t                    range;
    ngx_stream_complex_value_t  *args;

    rc = ngx_stream_var_get_cached_random(s, v, rule);
    if (rc != NGX_DECLINED) {
        return rc;
    }

    if (rule->args->nelts == 0) {
        p = ngx_pnalloc(s->connection->pool, NGX_INT_T_LEN);
        if (p == NULL) {
            return NGX_ERROR;
        }

#if (nginx_version >= 1031003)
        random_value = ngx_stream_var_helper_random64()
                       & (uint64_t) NGX_MAX_INT_T_VALUE;
        v->len = ngx_sprintf(p, "%ui", (ngx_uint_t) random_value) - p;
#else
        v->len = ngx_sprintf(p, "%ui", ngx_random()) - p;
#endif
        v->data = p;

        return ngx_stream_var_cache_random(s, v, rule);
    }

    args = rule->args->elts;

    /* Compute the start and end values */

    if (ngx_stream_complex_value(s, &args[0], &range) != NGX_OK) {
        return NGX_ERROR;
    }

    if (range.len == 0) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: start argument is empty",
                      &rule->func->name);
        return NGX_ERROR;
    }

    start = ngx_atoi(range.data, range.len);

    if (start == NGX_ERROR) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid start value",
                      &rule->func->name);
        return NGX_ERROR;
    }

    if (rule->args->nelts == 2) {
        if (ngx_stream_complex_value(s, &args[1], &range) != NGX_OK) {
            return NGX_ERROR;
        }

        if (range.len == 0) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: end argument is empty",
                          &rule->func->name);
            return NGX_ERROR;
        }

        end = ngx_atoi(range.data, range.len);

        if (end == NGX_ERROR || start > end) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: invalid end value",
                          &rule->func->name);
            return NGX_ERROR;
        }

    } else {
        end = start;
        start = 0;
    }

    if (start == end) {
        p = ngx_pnalloc(s->connection->pool, NGX_INT_T_LEN);
        if (p == NULL) {
            return NGX_ERROR;
        }

        v->len = ngx_sprintf(p, "%i", start) - p;
        v->data = p;

        return ngx_stream_var_cache_random(s, v, rule);
    }

    /* Generate a random number between start and end (inclusive) */
#if (nginx_version >= 1031003)
    random_value = ngx_stream_var_helper_random64();
#else
    random_value = ngx_random();
#endif

    n = start
        + (ngx_int_t) (random_value % ((uint64_t) end - start + 1));

    /* Allocate memory for the result string */

    p = ngx_pnalloc(s->connection->pool, NGX_INT_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_sprintf(p, "%i", n) - p;
    v->data = p;

    return ngx_stream_var_cache_random(s, v, rule);
}


static ngx_int_t
ngx_stream_var_hexrand_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p;
    ngx_int_t                    n;
    ngx_int_t                    rc;
    ngx_str_t                    length;
    ngx_stream_complex_value_t  *args;

#if (nginx_version >= 1031003)
    uint64_t  random_bytes[2];
#elif (NGX_OPENSSL)
    u_char    random_bytes[16];
#endif

    rc = ngx_stream_var_get_cached_random(s, v, rule);
    if (rc != NGX_DECLINED) {
        return rc;
    }

    if (rule->args->nelts == 0) {
        n = 32;

    } else {
        args = rule->args->elts;

        if (ngx_stream_complex_value(s, &args[0], &length) != NGX_OK) {
            return NGX_ERROR;
        }

        if (length.len == 0) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: length argument is empty",
                          &rule->func->name);
            return NGX_ERROR;
        }

        n = ngx_atoi(length.data, length.len);
        if (n == NGX_ERROR || n <= 0 || n > 32) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: invalid length value",
                          &rule->func->name);
            return NGX_ERROR;
        }
    }

    p = ngx_pnalloc(s->connection->pool, 32);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = (size_t) n;
    v->data = p;

#if (nginx_version >= 1031003)

    random_bytes[0] = ngx_stream_var_helper_random64();
    random_bytes[1] = ngx_stream_var_helper_random64();

    ngx_hex_dump(p, (u_char *) random_bytes, 16);

#else

#if (NGX_OPENSSL)

    if (RAND_bytes(random_bytes, 16) == 1) {
        ngx_hex_dump(p, random_bytes, 16);
        return ngx_stream_var_cache_random(s, v, rule);
    }

    ngx_ssl_error(NGX_LOG_ERR, s->connection->log, 0, "RAND_bytes() failed");

#endif

    ngx_sprintf(p, "%08xD%08xD%08xD%08xD",
                (uint32_t) ngx_random(), (uint32_t) ngx_random(),
                (uint32_t) ngx_random(), (uint32_t) ngx_random());

#endif

    return ngx_stream_var_cache_random(s, v, rule);
}


static ngx_int_t
ngx_stream_var_hex_encode_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_str_t                    val;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (val.len == 0) {
        v->len = 0;
        v->data = (u_char *) "";
        return NGX_OK;
    }

    if (val.len > NGX_STREAM_VAR_MAX_LEN / 2) {
        return NGX_ERROR;
    }

    v->len = val.len * 2;
    v->data = ngx_pnalloc(s->connection->pool, v->len);
    if (v->data == NULL) {
        return NGX_ERROR;
    }

    ngx_hex_dump(v->data, val.data, val.len);

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_hex_decode_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    size_t                       i;
    u_char                      *p;
    ngx_int_t                    byte;
    ngx_str_t                    val;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (val.len % 2 != 0) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: input length must be even",
                      &rule->func->name);
        return NGX_ERROR;
    }

    p = val.data;
    v->len = val.len >> 1;

    v->data = ngx_palloc(s->connection->pool, v->len);
    if (v->data == NULL) {
        return NGX_ERROR;
    }

    for (i = 0; i < v->len; i++) {
        byte = ngx_hextoi(p, 2);
        if (byte == NGX_ERROR || byte > 255) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: input contains invalid hexadecimal data",
                          &rule->func->name);
            return NGX_ERROR;
        }

        p += 2;
        v->data[i] = (u_char) byte;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_itohex_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p;
    ngx_int_t                    n;
    ngx_str_t                    val;
    ngx_flag_t                   is_negative;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (val.len == 0) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: input is empty",
                      &rule->func->name);
        return NGX_ERROR;
    }

    is_negative = 0;
    if (val.data[0] == '-') {
        is_negative = 1;
        val.data++;
        val.len--;
    }

    n = ngx_atoi(val.data, val.len);
    if (n == NGX_ERROR) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: input is not a valid decimal integer",
                      &rule->func->name);
        return NGX_ERROR;
    }

    p = ngx_pnalloc(s->connection->pool, NGX_INT_T_LEN + 1);
    if (p == NULL) {
        return NGX_ERROR;
    }

    if (is_negative) {
        v->len = ngx_sprintf(p, "-%xi", n) - p;

    } else {
        v->len = ngx_sprintf(p, "%xi", n) - p;
    }

    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_hextoi_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p;
    ngx_int_t                    n;
    ngx_str_t                    val;
    ngx_flag_t                   is_negative;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (val.len == 0) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: input is empty",
                      &rule->func->name);
        return NGX_ERROR;
    }

    is_negative = 0;
    if (val.data[0] == '-') {
        is_negative = 1;
        val.data++;
        val.len--;
    }

    n = ngx_hextoi(val.data, val.len);
    if (n == NGX_ERROR) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: input is not a valid hexadecimal integer",
                      &rule->func->name);
        return NGX_ERROR;
    }

    p = ngx_pnalloc(s->connection->pool, NGX_INT_T_LEN + 1);
    if (p == NULL) {
        return NGX_ERROR;
    }

    if (is_negative) {
        v->len = ngx_sprintf(p, "-%i", n) - p;

    } else {
        v->len = ngx_sprintf(p, "%i", n) - p;
    }

    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_escape_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    size_t                       len;
    u_char                      *src, *dst;
    ngx_str_t                    val;
    uintptr_t                    escape;
    ngx_uint_t                   type;
    ngx_stream_complex_value_t  *args;

    switch (rule->func->type) {

    case NGX_STREAM_VAR_FUNC_ESCAPE_URI:
        type = NGX_ESCAPE_URI;
        break;

    case NGX_STREAM_VAR_FUNC_ESCAPE_ARGS:
        type = NGX_ESCAPE_ARGS;
        break;

    case NGX_STREAM_VAR_FUNC_ESCAPE_URI_COMPONENT:
        type = NGX_ESCAPE_URI_COMPONENT;
        break;

    case NGX_STREAM_VAR_FUNC_ESCAPE_HTML:
        type = NGX_ESCAPE_HTML;
        break;

    default:
        return NGX_ERROR;
    }

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (val.len == 0) {
        v->len = 0;
        v->data = (u_char *) "";
        return NGX_OK;
    }

    src = val.data;

    escape = ngx_escape_uri(NULL, src, val.len, type);
    if (val.len > NGX_STREAM_VAR_MAX_LEN
        || escape > (NGX_STREAM_VAR_MAX_LEN - val.len) / 2)
    {
        return NGX_ERROR;
    }

    len = val.len + 2 * escape;

    dst = ngx_pnalloc(s->connection->pool, len);
    if (dst == NULL) {
        return NGX_ERROR;
    }

    if (escape == 0) {
        ngx_memcpy(dst, src, val.len);

    } else {
        ngx_escape_uri(dst, src, val.len, type);
    }

    v->len = len;
    v->data = dst;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_unescape_uri_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *src, *dst, *p;
    ngx_str_t                    val;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (val.len == 0) {
        v->len = 0;
        v->data = (u_char *) "";
        return NGX_OK;
    }

    p = ngx_pnalloc(s->connection->pool, val.len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    src = val.data;
    dst = p;

    ngx_unescape_uri(&dst, &src, val.len, NGX_UNESCAPE_URI);

    v->data = p;
    v->len = dst - p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_base64_encode_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_str_t                    val, dst;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (val.len == 0) {
        v->len = 0;
        v->data = (u_char *) "";
        return NGX_OK;
    }

    dst.len = ngx_base64_encoded_length(val.len);

    if (rule->func->type != NGX_STREAM_VAR_FUNC_BASE64_ENCODE
        && val.len % 3 != 0)
    {
        dst.len -= 3 - val.len % 3;
    }

    if (dst.len > NGX_STREAM_VAR_MAX_LEN) {
        return NGX_ERROR;
    }

    dst.data = ngx_pnalloc(s->connection->pool, dst.len);
    if (dst.data == NULL) {
        return NGX_ERROR;
    }

    if (rule->func->type == NGX_STREAM_VAR_FUNC_BASE64_ENCODE) {
        ngx_encode_base64(&dst, &val);

    } else {
        ngx_encode_base64url(&dst, &val);
    }

    v->len = dst.len;
    v->data = dst.data;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_base64_decode_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_int_t                    rc;
    ngx_str_t                    val, dst;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (val.len == 0) {
        v->len = 0;
        v->data = (u_char *) "";
        return NGX_OK;
    }

    dst.len = ngx_base64_decoded_length(val.len);
    dst.data = ngx_pnalloc(s->connection->pool, dst.len);
    if (dst.data == NULL) {
        return NGX_ERROR;
    }

    if (rule->func->type == NGX_STREAM_VAR_FUNC_BASE64_DECODE) {
        rc = ngx_decode_base64(&dst, &val);

    } else {
        rc = ngx_decode_base64url(&dst, &val);
    }

    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: failed to decode input",
                      &rule->func->name);
        return NGX_ERROR;
    }

    v->len = dst.len;
    v->data = dst.data;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_crc32_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p;
    ngx_str_t                    val;
    ngx_uint_t                   crc;
    ngx_stream_complex_value_t  *args;

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (val.len < 64) {
        crc = ngx_crc32_short(val.data, val.len);

    } else {
        crc = ngx_crc32_long(val.data, val.len);
    }

    p = ngx_pnalloc(s->connection->pool, 8 + 1);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_sprintf(p, "%08xD", crc) - p;
    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_md5_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_md5_t                    md5;
    ngx_str_t                    val;
    ngx_stream_complex_value_t  *args;
    u_char                       hash[16];

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    v->data = ngx_pnalloc(s->connection->pool, 16 * 2);
    if (v->data == NULL) {
        return NGX_ERROR;
    }

    ngx_md5_init(&md5);
    ngx_md5_update(&md5, val.data, val.len);
    ngx_md5_final(hash, &md5);

    ngx_hex_dump(v->data, hash, 16);
    v->len = 16 * 2;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_sha1_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_str_t                    val;
    ngx_sha1_t                   sha1;
    ngx_stream_complex_value_t  *args;
    u_char                       hash[20];

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    v->data = ngx_pnalloc(s->connection->pool, 20 * 2);
    if (v->data == NULL) {
        return NGX_ERROR;
    }

    ngx_sha1_init(&sha1);
    ngx_sha1_update(&sha1, val.data, val.len);
    ngx_sha1_final(hash, &sha1);

    ngx_hex_dump(v->data, hash, 20);
    v->len = 20 * 2;

    return NGX_OK;
}


#if (NGX_OPENSSL)

static ngx_int_t
ngx_stream_var_sha_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    size_t                       hash_len;
    ngx_str_t                    val;
    EVP_MD_CTX                  *md;
    const EVP_MD                *evp_md;
    ngx_stream_complex_value_t  *args;
    u_char                       hash[EVP_MAX_MD_SIZE];

    switch (rule->func->type) {

    case NGX_STREAM_VAR_FUNC_SHA224:
        evp_md = EVP_sha224();
        hash_len = 28;
        break;

    case NGX_STREAM_VAR_FUNC_SHA256:
        evp_md = EVP_sha256();
        hash_len = 32;
        break;

    case NGX_STREAM_VAR_FUNC_SHA384:
        evp_md = EVP_sha384();
        hash_len = 48;
        break;

    case NGX_STREAM_VAR_FUNC_SHA512:
        evp_md = EVP_sha512();
        hash_len = 64;
        break;

    default:
        return NGX_ERROR;
    }

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    md = EVP_MD_CTX_create();
    if (md == NULL) {
        return NGX_ERROR;
    }

    if (EVP_DigestInit_ex(md, evp_md, NULL) == 0) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: EVP_DigestInit_ex() failed",
                      &rule->func->name);
        goto failed;
    }

    if (EVP_DigestUpdate(md, val.data, val.len) == 0) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: EVP_DigestUpdate() failed",
                      &rule->func->name);
        goto failed;
    }

    if (EVP_DigestFinal_ex(md, hash, NULL) == 0) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: EVP_DigestFinal_ex() failed",
                      &rule->func->name);
        goto failed;
    }

    EVP_MD_CTX_destroy(md);

    v->data = ngx_pnalloc(s->connection->pool, hash_len * 2);
    if (v->data == NULL) {
        return NGX_ERROR;
    }

    ngx_hex_dump(v->data, hash, hash_len);
    v->len = hash_len * 2;

    return NGX_OK;

failed:

    EVP_MD_CTX_destroy(md);

    return NGX_ERROR;
}


static ngx_int_t
ngx_stream_var_hmac_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    ngx_str_t                    val_src, val_secret;
    const EVP_MD                *evp_md;
    unsigned int                 md_len;
    ngx_stream_complex_value_t  *args;
    unsigned char                md[EVP_MAX_MD_SIZE];

    switch (rule->func->type) {

    case NGX_STREAM_VAR_FUNC_HMAC_MD5:
        evp_md = EVP_md5();
        break;

    case NGX_STREAM_VAR_FUNC_HMAC_SHA1:
        evp_md = EVP_sha1();
        break;

    case NGX_STREAM_VAR_FUNC_HMAC_SHA224:
        evp_md = EVP_sha224();
        break;

    case NGX_STREAM_VAR_FUNC_HMAC_SHA256:
        evp_md = EVP_sha256();
        break;

    case NGX_STREAM_VAR_FUNC_HMAC_SHA384:
        evp_md = EVP_sha384();
        break;

    case NGX_STREAM_VAR_FUNC_HMAC_SHA512:
        evp_md = EVP_sha512();
        break;

    default:
        return NGX_ERROR;
    }

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &val_src) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_stream_complex_value(s, &args[1], &val_secret) != NGX_OK) {
        return NGX_ERROR;
    }

    md_len = 0;

    HMAC(evp_md, val_secret.data, val_secret.len,
         val_src.data, val_src.len, md, &md_len);

    if (md_len == 0 || md_len > EVP_MAX_MD_SIZE) {
        return NGX_ERROR;
    }

    v->data = ngx_pnalloc(s->connection->pool, md_len);
    if (v->data == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(v->data, &md, md_len);
    v->len = md_len;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_cipher_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    int                              n, last;
    char                            *err;
    size_t                           len, prefix, size;
    u_char                          *p, *iv, *output;
    ngx_int_t                        rc;
    ngx_str_t                        data, key, aad;
    ngx_uint_t                       i, encrypt;
    EVP_CIPHER_CTX                  *cipher_ctx;
    const EVP_CIPHER                *cipher;

#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
    EVP_CIPHER                      *fetched;
#endif

    ngx_stream_complex_value_t      *args;
    ngx_stream_var_crypto_ctx_t     *cache;
    ngx_stream_var_crypto_value_t   *entry;
    ngx_stream_var_crypto_value_t    value;
    ngx_stream_var_cipher_options_t  options;
    u_char                           nonce[EVP_MAX_IV_LENGTH];

    args = rule->args->elts;
    value.rule = rule;
    value.nargs = NGX_STREAM_VAR_CIPHER_ARGS;

    for (i = 0; i < NGX_STREAM_VAR_CIPHER_ARGS; i++) {
        if (ngx_stream_complex_value(s, &args[i], &value.args[i]) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    if (ngx_stream_var_cipher_options(value.args, rule->u.cipher_flags,
                                      (1 << NGX_STREAM_VAR_CIPHER_ARGS) - 1,
                                      rule->func->type, &options, &err)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    encrypt = options.encrypt;
    cache = NULL;

    if (encrypt) {
        cache = ngx_stream_var_crypto_get_cache(s);
        if (cache == NULL) {
            return NGX_ERROR;
        }

        ngx_stream_var_crypto_hash(&value);
        entry = ngx_stream_var_crypto_lookup(cache, &value);
        if (entry != NULL) {
            v->data = entry->value.data;
            v->len = entry->value.len;
            return NGX_OK;
        }
    }

    data = value.args[NGX_STREAM_VAR_CIPHER_DATA];
    key = value.args[NGX_STREAM_VAR_CIPHER_KEY];
    aad = value.args[NGX_STREAM_VAR_CIPHER_AAD];

    if (data.len > INT_MAX - EVP_MAX_BLOCK_LENGTH
        || aad.len > INT_MAX)
    {
        return NGX_ERROR;
    }

    prefix = options.packed ? options.cipher->iv_len : 0;
    iv = NULL;

    if (!encrypt) {
        if (data.len < prefix + options.cipher->tag_len) {
            return NGX_ERROR;
        }

        if (prefix) {
            iv = data.data;
            data.data += prefix;
            data.len -= prefix;
        }

        data.len -= options.cipher->tag_len;
    }

    if (iv == NULL && options.cipher->iv_len) {
        if (rule->u.cipher_flags & (1 << NGX_STREAM_VAR_CIPHER_IV)) {
            iv = value.args[NGX_STREAM_VAR_CIPHER_IV].data;

        } else {
            if (!encrypt || RAND_bytes(nonce, options.cipher->iv_len) != 1) {
                ERR_clear_error();
                return NGX_ERROR;
            }

            iv = nonce;
        }
    }

    size = data.len + EVP_MAX_BLOCK_LENGTH;
    if (encrypt) {
        size += prefix + options.cipher->tag_len;
    }

    output = ngx_pnalloc(s->connection->pool, size);
    if (output == NULL) {
        return NGX_ERROR;
    }

    ERR_clear_error();

    cipher_ctx = EVP_CIPHER_CTX_new();
    if (cipher_ctx == NULL) {
        ERR_clear_error();
        return NGX_ERROR;
    }

    rc = NGX_ERROR;

#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
    fetched = EVP_CIPHER_fetch(NULL, (char *) options.cipher->name.data, NULL);
    cipher = fetched;
#else
    cipher = EVP_get_cipherbyname((char *) options.cipher->name.data);
#endif

    if (cipher == NULL
        || EVP_CipherInit_ex(cipher_ctx, cipher, NULL, NULL, NULL, encrypt)
           != 1
        || EVP_CIPHER_CTX_set_padding(cipher_ctx, options.padding) != 1)
    {
        goto done;
    }

    if (options.cipher->tag_len
        && EVP_CIPHER_CTX_ctrl(cipher_ctx, EVP_CTRL_AEAD_SET_IVLEN,
                               options.cipher->iv_len, NULL) != 1)
    {
        goto done;
    }

    if (EVP_CipherInit_ex(cipher_ctx, NULL, NULL, key.data, iv, encrypt) != 1) {
        goto done;
    }

    if (options.cipher->tag_len) {
        if (!encrypt
            && EVP_CIPHER_CTX_ctrl(cipher_ctx, EVP_CTRL_AEAD_SET_TAG,
                                   options.cipher->tag_len,
                                   data.data + data.len) != 1)
        {
            goto done;
        }

        if (aad.len
            && EVP_CipherUpdate(cipher_ctx, NULL, &n, aad.data, aad.len) != 1)
        {
            goto done;
        }
    }

    p = output;
    if (encrypt && prefix) {
        p = ngx_cpymem(p, iv, prefix);
    }

    if (EVP_CipherUpdate(cipher_ctx, p, &n,
                         data.len ? data.data : (u_char *) "", data.len) != 1
        || EVP_CipherFinal_ex(cipher_ctx, p + n, &last) != 1)
    {
        goto done;
    }

    len = n + last;

    if (encrypt && options.cipher->tag_len) {
        if (EVP_CIPHER_CTX_ctrl(cipher_ctx, EVP_CTRL_AEAD_GET_TAG,
                                options.cipher->tag_len, p + len) != 1)
        {
            goto done;
        }

        len += options.cipher->tag_len;
    }

    if (encrypt) {
        len += prefix;
        value.value.data = output;
        value.value.len = len;

        if (ngx_stream_var_crypto_store(s->connection->pool, cache, &value)
            != NGX_OK)
        {
            goto done;
        }
    }

    v->data = output;
    v->len = len;
    rc = NGX_OK;

done:

    EVP_CIPHER_CTX_free(cipher_ctx);

#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
    EVP_CIPHER_free(fetched);
#endif

    ERR_clear_error();

    if (rc != NGX_OK) {
        OPENSSL_cleanse(output, size);
    }

    return rc;
}


static ngx_int_t
ngx_stream_var_rsa_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    int                             key_size, hash_size, der_size;
    char                           *err;
    size_t                          size, len;
    u_char                         *output, *der, *label;
    EVP_PKEY                       *key;
    ngx_int_t                       rc;
    ngx_str_t                      *data, *signature;
    EVP_MD_CTX                     *mdctx;
    ngx_uint_t                      i, verify, temporary;
    EVP_PKEY_CTX                   *pctx;
    ngx_stream_var_rsa_conf_t      *conf;
    ngx_stream_complex_value_t     *args;
    ngx_stream_var_crypto_ctx_t    *cache;
    ngx_stream_var_rsa_options_t    options;
    ngx_stream_var_crypto_value_t  *entry;
    ngx_stream_var_crypto_value_t   value;

    verify = rule->func->type == NGX_STREAM_VAR_FUNC_RSA_VERIFY;
    if (verify) {
        v->data = (u_char *) "0";
        v->len = 1;
    }

    key = NULL;
    pctx = NULL;
    mdctx = NULL;
    output = NULL;
    der = NULL;
    label = NULL;
    cache = NULL;
    size = 0;
    temporary = 0;
    rc = NGX_ERROR;
    conf = rule->u.rsa;
    args = rule->args->elts;
    value.rule = rule;
    value.nargs = NGX_STREAM_VAR_RSA_ARGS + 1;

    for (i = 0; i < NGX_STREAM_VAR_RSA_ARGS; i++) {
        if (ngx_stream_complex_value(s, &args[i], &value.args[i]) != NGX_OK) {
            goto done;
        }
    }

    if (ngx_stream_var_rsa_options(value.args, conf->flags,
                                   (1 << NGX_STREAM_VAR_RSA_ARGS) - 1,
                                   rule->func->type, &options, &err) != NGX_OK)
    {
        goto done;
    }

    key = conf->key;
    if (key == NULL) {
        temporary = 1;
        key = ngx_stream_var_rsa_load_key(
                          s->connection->pool, &conf->prefix,
                          &value.args[NGX_STREAM_VAR_RSA_KEY],
                          &value.args[NGX_STREAM_VAR_RSA_PASSWORD],
                          options.private_key);
        if (key == NULL) {
            goto done;
        }
    }

    ERR_clear_error();

    if (options.cache) {
        der_size = i2d_PUBKEY(key, &der);
        if (der_size <= 0) {
            goto done;
        }

        value.args[NGX_STREAM_VAR_RSA_ARGS].data = der;
        value.args[NGX_STREAM_VAR_RSA_ARGS].len = der_size;
        cache = ngx_stream_var_crypto_get_cache(s);
        if (cache == NULL) {
            goto done;
        }

        ngx_stream_var_crypto_hash(&value);
        entry = ngx_stream_var_crypto_lookup(cache, &value);
        if (entry != NULL) {
            v->data = entry->value.data;
            v->len = entry->value.len;
            rc = NGX_OK;
            goto done;
        }
    }

    data = &value.args[NGX_STREAM_VAR_RSA_DATA];
    signature = &value.args[NGX_STREAM_VAR_RSA_SIGNATURE];
    key_size = EVP_PKEY_size(key);
    hash_size = EVP_MD_size(options.md);
    if (key_size <= 0 || hash_size <= 0) {
        goto done;
    }

    if (options.signing) {
        mdctx = EVP_MD_CTX_new();
        if (mdctx == NULL) {
            goto done;
        }

        if (verify) {
            if (signature->len != (size_t) key_size
                || EVP_DigestVerifyInit(mdctx, &pctx, options.md, NULL, key)
                   != 1)
            {
                goto done;
            }

        } else if (EVP_DigestSignInit(mdctx, &pctx, options.md, NULL, key)
                   != 1)
        {
            goto done;
        }

        if (EVP_PKEY_CTX_set_rsa_padding(pctx, options.padding) <= 0) {
            goto done;
        }

        if (options.padding == RSA_PKCS1_PSS_PADDING
            && (EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, options.mgf1_md) <= 0
                || EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, options.salt_length)
                   <= 0))
        {
            goto done;
        }

        if (verify) {
            if (EVP_DigestVerify(mdctx, signature->data, signature->len,
                                 data->len ? data->data : (u_char *) "",
                                 data->len) == 1)
            {
                v->data = (u_char *) "1";
            }

            rc = NGX_OK;
            goto done;
        }

    } else {
        if (options.private_key) {
            if (data->len != (size_t) key_size) {
                goto done;
            }

        } else if (key_size < 2 * hash_size + 2
                   || data->len > (size_t) (key_size - 2 * hash_size - 2))
        {
            goto done;
        }

        pctx = EVP_PKEY_CTX_new(key, NULL);
        if (pctx == NULL) {
            goto done;
        }

        if ((options.private_key ? EVP_PKEY_decrypt_init(pctx)
                                 : EVP_PKEY_encrypt_init(pctx)) <= 0
            || EVP_PKEY_CTX_set_rsa_padding(pctx, options.padding) <= 0
            || EVP_PKEY_CTX_set_rsa_oaep_md(pctx, options.md) <= 0
            || EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, options.mgf1_md) <= 0)
        {
            goto done;
        }

        len = value.args[NGX_STREAM_VAR_RSA_LABEL].len;
        if (len) {
            label = OPENSSL_malloc(len);
            if (label == NULL) {
                goto done;
            }

            ngx_memcpy(label, value.args[NGX_STREAM_VAR_RSA_LABEL].data, len);

            if (EVP_PKEY_CTX_set0_rsa_oaep_label(pctx, label, (int) len) <= 0) {
                goto done;
            }

            label = NULL;
        }
    }

    size = key_size;
    len = size;
    output = ngx_pnalloc(s->connection->pool, size);
    if (output == NULL) {
        goto done;
    }

    if (options.signing) {
        if (EVP_DigestSign(mdctx, output, &len,
                           data->len ? data->data : (u_char *) "", data->len)
            != 1)
        {
            goto done;
        }

    } else if (options.private_key) {
        if (EVP_PKEY_decrypt(pctx, output, &len, data->data, data->len) <= 0) {
            goto done;
        }

    } else if (EVP_PKEY_encrypt(pctx, output, &len,
                                data->len ? data->data : (u_char *) "",
                                data->len) <= 0)
    {
        goto done;
    }

    if (options.cache) {
        value.value.data = output;
        value.value.len = len;

        if (ngx_stream_var_crypto_store(s->connection->pool, cache, &value)
            != NGX_OK)
        {
            goto done;
        }
    }

    v->data = output;
    v->len = len;
    rc = NGX_OK;

done:

    if (mdctx != NULL) {
        EVP_MD_CTX_free(mdctx);

    } else {
        EVP_PKEY_CTX_free(pctx);
    }

    if (temporary) {
        EVP_PKEY_free(key);
    }

    OPENSSL_free(der);
    OPENSSL_free(label);
    ERR_clear_error();

    if (rc != NGX_OK && output != NULL) {
        OPENSSL_cleanse(output, size);
    }

    return verify ? NGX_OK : rc;
}

#endif


static ngx_int_t
ngx_stream_var_get_time(time_t ts, ngx_uint_t local, struct tm *tm)
{
    struct tm  *tp;

#if (NGX_HAVE_LOCALTIME_R)
    tp = local ? localtime_r(&ts, tm) : gmtime_r(&ts, tm);
#else
    tp = local ? localtime(&ts) : gmtime(&ts);
#endif

    if (tp == NULL || tp->tm_year > (int) NGX_MAX_INT32_VALUE - 1900) {
        return NGX_ERROR;
    }

#if !(NGX_HAVE_LOCALTIME_R)
    *tm = *tp;
#endif

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_gmt_time_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    time_t                       ts;
    u_char                      *p;
    ngx_str_t                    val, format;
    struct tm                    tm;
    ngx_stream_complex_value_t  *args;
    char                         buf[2048];
    char                         fmt[2048];

    args = rule->args->elts;

    if (rule->args->nelts == 1) {
        if (ngx_stream_complex_value(s, &args[0], &format) != NGX_OK) {
            return NGX_ERROR;
        }

        ts = ngx_time();

    } else {
        if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
            return NGX_ERROR;
        }

        ts = ngx_atotm(val.data, val.len);
        if (ts == NGX_ERROR) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: invalid Unix timestamp",
                          &rule->func->name);
            return NGX_ERROR;
        }

        if (ngx_stream_complex_value(s, &args[1], &format) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    if (format.len == 9
        && ngx_strncmp(format.data, "http_time", 9) == 0)
    {
        p = ngx_pnalloc(s->connection->pool,
                        sizeof("Mon, 28 Sep 1970 06:00:00 GMT") - 1);
        if (p == NULL) {
            return NGX_ERROR;
        }

        v->len = ngx_http_time(p, ts) - p;
        v->data = p;

        return NGX_OK;
    }

    if (format.len == 11
        && ngx_strncmp(format.data, "cookie_time", 11) == 0)
    {
        p = ngx_pnalloc(s->connection->pool,
                        sizeof("Thu, 18-Nov-2010 11:27:35 GMT") - 1);
        if (p == NULL) {
            return NGX_ERROR;
        }

        v->len = ngx_http_cookie_time(p, ts) - p;
        v->data = p;

        return NGX_OK;
    }

    if (format.len >= sizeof(fmt)) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: format is too long",
                      &rule->func->name);
        return NGX_ERROR;
    }

    if (format.len == sizeof("%s") - 1 && format.data[0] == '%'
        && format.data[1] == 's')
    {
        v->data = ngx_pnalloc(s->connection->pool, NGX_TIME_T_LEN);
        if (v->data == NULL) {
            return NGX_ERROR;
        }

        v->len = ngx_sprintf(v->data, "%T", ts) - v->data;
        return NGX_OK;
    }

    ngx_memcpy(fmt, format.data, format.len);
    fmt[format.len] = '\0';

    if (ngx_stream_var_get_time(ts, 0, &tm) != NGX_OK) {
        return NGX_ERROR;
    }

    v->len = strftime(buf, sizeof(buf), fmt, &tm);
    if (v->len == 0) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: strftime() failed",
                      &rule->func->name);
        return NGX_ERROR;
    }

    v->data = ngx_pnalloc(s->connection->pool, v->len);
    if (v->data == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(v->data, buf, v->len);

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_local_time_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    time_t                       ts;
    ngx_str_t                    val, format;
    struct tm                    tm;
    ngx_stream_complex_value_t  *args;
    char                         buf[2048];
    char                         fmt[2048];

    args = rule->args->elts;

    if (rule->args->nelts == 1) {
        if (ngx_stream_complex_value(s, &args[0], &format) != NGX_OK) {
            return NGX_ERROR;
        }

        ts = ngx_time();

    } else {
        if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
            return NGX_ERROR;
        }

        ts = ngx_atotm(val.data, val.len);
        if (ts == NGX_ERROR) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: invalid Unix timestamp",
                          &rule->func->name);
            return NGX_ERROR;
        }

        if (ngx_stream_complex_value(s, &args[1], &format) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    if (format.len >= sizeof(fmt)) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: format is too long",
                      &rule->func->name);
        return NGX_ERROR;
    }

    if (format.len == sizeof("%s") - 1 && format.data[0] == '%'
        && format.data[1] == 's')
    {
        v->data = ngx_pnalloc(s->connection->pool, NGX_TIME_T_LEN);
        if (v->data == NULL) {
            return NGX_ERROR;
        }

        v->len = ngx_sprintf(v->data, "%T", ts) - v->data;

        return NGX_OK;
    }

    ngx_memcpy(fmt, format.data, format.len);
    fmt[format.len] = '\0';

    if (ngx_stream_var_get_time(ts, 1, &tm) != NGX_OK) {
        return NGX_ERROR;
    }

    v->len = strftime(buf, sizeof(buf), fmt, &tm);
    if (v->len == 0) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: strftime() failed",
                      &rule->func->name);
        return NGX_ERROR;
    }

    v->data = ngx_pnalloc(s->connection->pool, v->len);
    if (v->data == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(v->data, buf, v->len);

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_unix_time_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    time_t                       ts;
    u_char                      *p;
    struct tm                    tm;
    ngx_int_t                    timezone_offset;
    ngx_str_t                    val, format, timezone;
    ngx_uint_t                   i;
    ngx_stream_complex_value_t  *args;
    char                         buf[2048];

    args = rule->args->elts;

    if (rule->args->nelts == 0) {
        ts = ngx_time();
        goto set_unix_time;
    }

    if (rule->args->nelts == 1) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid number of arguments",
                      &rule->func->name);
        return NGX_ERROR;
    }

    if (ngx_stream_complex_value(s, &args[0], &val) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_stream_complex_value(s, &args[1], &format) != NGX_OK) {
        return NGX_ERROR;
    }

    if (format.len == 9
        && ngx_strncmp(format.data, "http_time", 9) == 0)
    {
        ts = ngx_parse_http_time(val.data, val.len);
        if (ts == NGX_ERROR) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: failed to parse HTTP time",
                          &rule->func->name);
            return NGX_ERROR;
        }

        goto set_unix_time;
    }

    timezone_offset = 0;

    if (rule->args->nelts == 3) {
        if (ngx_stream_complex_value(s, &args[2], &timezone) != NGX_OK) {
            return NGX_ERROR;
        }

        if (timezone.len < 3
            || ngx_strncasecmp(timezone.data, (u_char *) "gmt", 3) != 0)
        {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: invalid timezone format",
                          &rule->func->name);
            return NGX_ERROR;
        }

        timezone.len = timezone.len - 3;
        timezone.data = timezone.data + 3;

        if (timezone.len != 0) {
            if (timezone.len != 5
                || (timezone.data[0] != '+' && timezone.data[0] != '-'))
            {
                ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                              "var %V: invalid timezone format",
                              &rule->func->name);
                return NGX_ERROR;
            }

            for (i = 1; i < timezone.len; i++) {
                if (timezone.data[i] < '0' || timezone.data[i] > '9') {
                    ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                                  "var %V: invalid timezone offset value",
                                  &rule->func->name);
                    return NGX_ERROR;
                }
            }

            timezone_offset = (timezone.data[1] - '0') * 10 * 60 * 60;
            timezone_offset += (timezone.data[2] - '0') * 60 * 60;
            timezone_offset += (timezone.data[3] - '0') * 10 * 60;
            timezone_offset += (timezone.data[4] - '0') * 60;

            if (timezone.data[0] == '-') {
                timezone_offset = -timezone_offset;
            }
        }
    }

    if (format.len >= sizeof(buf)) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: format is too long",
                      &rule->func->name);
        return NGX_ERROR;
    }

    ngx_memcpy(buf, format.data, format.len);
    buf[format.len] = '\0';

    if (val.len == 0) {
        return NGX_ERROR;
    }

    p = ngx_pnalloc(s->connection->pool, val.len + 1);
    if (p == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(p, val.data, val.len);
    p[val.len] = '\0';

    ngx_memzero(&tm, sizeof(struct tm));

    if (strptime((char *) p, buf, &tm) == NULL) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: failed to parse date string",
                      &rule->func->name);
        return NGX_ERROR;
    }

    ts = timegm(&tm);

    if ((timezone_offset > 0
         && ts < -NGX_MAX_TIME_T_VALUE - 1 + timezone_offset)
        || (timezone_offset < 0
            && ts > NGX_MAX_TIME_T_VALUE + timezone_offset))
    {
        return NGX_ERROR;
    }

    ts -= timezone_offset;

set_unix_time:

    p = ngx_pnalloc(s->connection->pool, NGX_TIME_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_sprintf(p, "%T", ts) - p;
    v->data = p;

    return NGX_OK;
}


static ngx_int_t
ngx_stream_var_cidr_handler(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, ngx_stream_var_rule_t *rule)
{
    u_char                      *p;
    in_addr_t                    ipv4_addr, network;
    ngx_int_t                    ipv4_bits, ipv6_bits;
    ngx_str_t                    ip, bits;
    ngx_stream_complex_value_t  *args;

#if (NGX_HAVE_INET6)
    ngx_uint_t       i, bytes, bits_in_byte;
    ngx_uint_t       is_ipv6;
    struct in6_addr  ipv6_addr, ipv6_network;
    u_char           ipv6_buf[16];
#endif

    args = rule->args->elts;

    if (ngx_stream_complex_value(s, &args[0], &ip) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_stream_complex_value(s, &args[1], &bits) != NGX_OK) {
        return NGX_ERROR;
    }

    ipv4_bits = ngx_atoi(bits.data, bits.len);
    if (ipv4_bits == NGX_ERROR || ipv4_bits == 0 || ipv4_bits > 32) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid IPv4 network bits \"%V\"",
                      &rule->func->name, &bits);
        return NGX_ERROR;
    }

    if (rule->args->nelts == 3) {
        if (ngx_stream_complex_value(s, &args[2], &bits) != NGX_OK) {
            return NGX_ERROR;
        }

        ipv6_bits = ngx_atoi(bits.data, bits.len);
        if (ipv6_bits == NGX_ERROR || ipv6_bits == 0 || ipv6_bits > 128) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: invalid IPv6 network bits \"%V\"",
                          &rule->func->name, &bits);
            return NGX_ERROR;
        }

    } else {
        ipv6_bits = ipv4_bits;
    }

    /* try to parse as IPv4 */

    ipv4_addr = ngx_inet_addr(ip.data, ip.len);

#if (NGX_HAVE_INET6)

    is_ipv6 = 0;

    if (ipv4_addr == INADDR_NONE) {
        /* try to parse as IPv6 */

        if (ngx_inet6_addr(ip.data, ip.len, ipv6_buf) != NGX_OK) {
            ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                          "var %V: invalid IP address \"%V\"",
                          &rule->func->name, &ip);
            return NGX_ERROR;
        }

        ngx_memcpy(&ipv6_addr, ipv6_buf, sizeof(struct in6_addr));

        /* check if it's IPv4-mapped IPv6 address */

        if (IN6_IS_ADDR_V4MAPPED(&ipv6_addr)) {
            p = ipv6_addr.s6_addr;

            ipv4_addr = (in_addr_t) p[12] << 24;
            ipv4_addr += p[13] << 16;
            ipv4_addr += p[14] << 8;
            ipv4_addr += p[15];

            ipv4_addr = htonl(ipv4_addr);

        } else {
            is_ipv6 = 1;
        }
    }

    if (is_ipv6) {
        /* apply IPv6 network mask */

        ngx_memzero(&ipv6_network, sizeof(struct in6_addr));

        bytes = ipv6_bits / 8;
        bits_in_byte = ipv6_bits % 8;

        for (i = 0; i < bytes; i++) {
            ipv6_network.s6_addr[i] = ipv6_addr.s6_addr[i];
        }

        if (bits_in_byte > 0) {
            ipv6_network.s6_addr[bytes] = ipv6_addr.s6_addr[bytes]
                                          & (0xff << (8 - bits_in_byte));
        }

        /* format as IPv6 network address */

        p = ngx_pnalloc(s->connection->pool, NGX_INET6_ADDRSTRLEN);
        if (p == NULL) {
            return NGX_ERROR;
        }

        v->len = ngx_inet6_ntop(ipv6_network.s6_addr, p, NGX_INET6_ADDRSTRLEN);
        if (v->len == 0) {
            return NGX_ERROR;
        }

        v->data = p;

        return NGX_OK;
    }

#else

    if (ipv4_addr == INADDR_NONE) {
        ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                      "var %V: invalid IP address \"%V\"",
                      &rule->func->name, &ip);
        return NGX_ERROR;
    }

#endif

    /* apply IPv4 network mask */

    ipv4_addr = ntohl(ipv4_addr);

    if (ipv4_bits == 32) {
        network = ipv4_addr;

    } else {
        network = ipv4_addr & (0xffffffff << (32 - ipv4_bits));
    }

    network = htonl(network);

    /* format as IPv4 network address */

    p = ngx_pnalloc(s->connection->pool, NGX_INET_ADDRSTRLEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_inet_ntop(AF_INET, &network, p, NGX_INET_ADDRSTRLEN);
    if (v->len == 0) {
        return NGX_ERROR;
    }

    v->data = p;

    return NGX_OK;
}

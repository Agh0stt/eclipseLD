#include "eld.h"
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

/* ── tokenizer ───────────────────────────────────────────────────────────── */

typedef struct {
    const char *src;
    const char *p;
    const char *path;
    int          line;
} Tok;

static void tok_init(Tok *t, const char *src, const char *path) {
    t->src  = src;
    t->p    = src;
    t->path = path;
    t->line = 1;
}

static void skip_ws(Tok *t) {
    for (;;) {
        /* whitespace */
        while (*t->p == ' '  || *t->p == '\t' ||
               *t->p == '\r' || *t->p == '\n') {
            if (*t->p == '\n') t->line++;
            t->p++;
        }
        /* C++ single line comment */
        if (t->p[0] == '/' && t->p[1] == '/') {
            while (*t->p && *t->p != '\n') t->p++;
            continue;
        }
        /* C block comment */
        if (t->p[0] == '/' && t->p[1] == '*') {
            t->p += 2;
            while (*t->p && !(t->p[0]=='*' && t->p[1]=='/')) {
                if (*t->p == '\n') t->line++;
                t->p++;
            }
            if (*t->p) t->p += 2;
            continue;
        }
        /* # line comment */
        if (*t->p == '#') {
            while (*t->p && *t->p != '\n') t->p++;
            continue;
        }
        break;
    }
}

/* peek next char */
static char tok_peek(Tok *t) {
    skip_ws(t);
    return *t->p;
}

/* read a word (identifier or number) into buf, return length */
static int tok_word(Tok *t, char *buf, int bufsz) {
    skip_ws(t);
    if (!*t->p) return 0;
    /* quoted string */
    if (*t->p == '"') {
        t->p++;
        int n = 0;
        while (*t->p && *t->p != '"') {
            if (n < bufsz-1) buf[n++] = *t->p;
            t->p++;
        }
        if (*t->p == '"') t->p++;
        buf[n] = 0;
        return n;
    }
    /* operator chars — return single char */
    if (*t->p == '(' || *t->p == ')' || *t->p == '{' || *t->p == '}' ||
        *t->p == ';' || *t->p == ',' || *t->p == '=' || *t->p == ':') {
        buf[0] = *t->p++;
        buf[1] = 0;
        return 1;
    }
    int n = 0;
    while (*t->p && !isspace((u8)*t->p) &&
           *t->p != '(' && *t->p != ')' &&
           *t->p != '{' && *t->p != '}' &&
           *t->p != ';' && *t->p != ',' &&
           *t->p != '=' && *t->p != ':') {
        if (n < bufsz-1) buf[n++] = *t->p;
        t->p++;
    }
    buf[n] = 0;
    return n;
}

/* consume a specific word, return 1 if matched */
static int tok_expect(Tok *t, const char *word) {
    const char *save = t->p;
    int saveline     = t->line;
    char buf[256];
    tok_word(t, buf, sizeof(buf));
    if (!strcmp(buf, word)) return 1;
    t->p    = save;
    t->line = saveline;
    return 0;
}

/* ── version script parser ────────────────────────────────────────────────── */
/* Syntax:
   VERSION_NAME {
     global: sym1; sym2; sym*;
     local:  *;
   };
   or anonymous:
   { global: ...; local: ...; };
*/
static void parse_version_script(LD *ld, Tok *t) {
    char buf[256];
    for (;;) {
        if (!tok_peek(t)) break;
        /* read version name or '{' */
        tok_word(t, buf, sizeof(buf));
        if (!buf[0]) break;

        if (ld->nversions >= MAX_VERSION_NODES)
            die("%s:%d: too many version nodes", t->path, t->line);
        VersionNode *vn = &ld->versions[ld->nversions++];
        memset(vn, 0, sizeof(*vn));

        if (strcmp(buf, "{") != 0) {
            snprintf(vn->name, sizeof(vn->name), "%s", buf);
            tok_expect(t, "{");
        }

        /* parse global: / local: lists */
        int in_local = 0;
        for (;;) {
            char w[256];
            tok_word(t, w, sizeof(w));
            if (!w[0] || !strcmp(w, "}")) break;
            if (!strcmp(w, "global") || !strcmp(w, "global:")) {
                tok_expect(t, ":");
                in_local = 0; continue;
            }
            if (!strcmp(w, "local") || !strcmp(w, "local:")) {
                tok_expect(t, ":");
                in_local = 1; continue;
            }
            if (!strcmp(w, ";")) continue;

            if (in_local) {
                if (!strcmp(w, "*")) { vn->local_wildcard = 1; }
                else if (vn->nlocals < 1024)
                    snprintf(vn->locals[vn->nlocals++], 256, "%s", w);
            } else {
                if (!strcmp(w, "*")) {
                    /* global wildcard — match everything */
                    if (vn->nglobals < 1024)
                        snprintf(vn->globals[vn->nglobals++], 256, "*");
                } else if (vn->nglobals < 1024) {
                    snprintf(vn->globals[vn->nglobals++], 256, "%s", w);
                }
            }
        }
        /* consume optional semicolon after '}' */
        tok_expect(t, ";");
    }
}

/* ── linker script parser ────────────────────────────────────────────────── */

static void parse_script(LD *ld, Tok *t);

static void parse_script_cmd(LD *ld, Tok *t, const char *cmd) {
    char buf[512];

    if (!strcmp(cmd, "ENTRY")) {
        tok_expect(t, "(");
        tok_word(t, buf, sizeof(buf));
        tok_expect(t, ")");
        if (ld->nscript_cmds < MAX_SCRIPT_CMDS) {
            LCmd *c = &ld->script_cmds[ld->nscript_cmds++];
            c->type = LCMD_ENTRY;
            snprintf(c->arg1, sizeof(c->arg1), "%s", buf);
        }
    } else if (!strcmp(cmd, "PROVIDE") || !strcmp(cmd, "PROVIDE_HIDDEN")) {
        tok_expect(t, "(");
        tok_word(t, buf, sizeof(buf)); /* sym name */
        tok_expect(t, "=");
        char val[256];
        tok_word(t, val, sizeof(val));
        tok_expect(t, ")");
        if (ld->nscript_cmds < MAX_SCRIPT_CMDS) {
            LCmd *c = &ld->script_cmds[ld->nscript_cmds++];
            c->type    = LCMD_PROVIDE;
            c->provide = 1;
            snprintf(c->arg1, sizeof(c->arg1), "%s", buf);
            c->val = (u64)strtoull(val, NULL, 0);
        }
    } else if (!strcmp(cmd, "ASSERT")) {
        tok_expect(t, "(");
        /* read until ',' for condition expression */
        char expr[256]; int ei = 0;
        while (tok_peek(t) && tok_peek(t) != ',' && tok_peek(t) != ')') {
            char w[64]; tok_word(t, w, sizeof(w));
            if (ei + (int)strlen(w) < 254) {
                strcpy(expr + ei, w); ei += strlen(w);
                expr[ei++] = ' ';
            }
        }
        if (ei) expr[ei-1]=0;
        tok_expect(t, ",");
        char msg[256]; tok_word(t, msg, sizeof(msg));
        tok_expect(t, ")");
        if (ld->nscript_cmds < MAX_SCRIPT_CMDS) {
            LCmd *c = &ld->script_cmds[ld->nscript_cmds++];
            c->type = LCMD_ASSERT;
            snprintf(c->arg1, sizeof(c->arg1), "%s", expr);
            snprintf(c->arg2, sizeof(c->arg2), "%s", msg);
        }
    } else if (!strcmp(cmd, "OUTPUT_ARCH")) {
        tok_expect(t, "(");
        tok_word(t, buf, sizeof(buf));
        tok_expect(t, ")");
        if (strcmp(buf, "aarch64") != 0 && strcmp(buf, "arm64") != 0 &&
            strcmp(buf, "aarch64:little") != 0)
            warn("script: OUTPUT_ARCH '%s' — only aarch64 supported", buf);
    } else if (!strcmp(cmd, "OUTPUT_FORMAT")) {
        tok_expect(t, "(");
        /* consume args */
        int depth = 1;
        while (tok_peek(t) && depth > 0) {
            char w[64]; tok_word(t, w, sizeof(w));
            if (!strcmp(w, "(")) depth++;
            else if (!strcmp(w, ")")) depth--;
        }
    } else if (!strcmp(cmd, "SEARCH_DIR")) {
        tok_expect(t, "(");
        tok_word(t, buf, sizeof(buf));
        tok_expect(t, ")");
        if (ld->nlib_paths < MAX_LIB_PATHS)
            snprintf(ld->lib_paths[ld->nlib_paths++], 512, "%s", buf);
        /* also record as script command for completeness */
        if (ld->nscript_cmds < MAX_SCRIPT_CMDS) {
            LCmd *c = &ld->script_cmds[ld->nscript_cmds++];
            c->type = LCMD_SEARCH_DIR;
            snprintf(c->arg1, sizeof(c->arg1), "%s", buf);
        }
    } else if (!strcmp(cmd, "EXTERN")) {
        tok_expect(t, "(");
        for (;;) {
            char w[256]; tok_word(t, w, sizeof(w));
            if (!w[0] || !strcmp(w, ")")) break;
            if (!strcmp(w, ";")) continue;
            /* force symbol undefined */
            if (ld->nundef_force < MAX_UNDEF_FORCE)
                snprintf(ld->undef_force[ld->nundef_force++], 256, "%s", w);
        }
    } else if (!strcmp(cmd, "INPUT") || !strcmp(cmd, "GROUP")) {
        tok_expect(t, "(");
        for (;;) {
            char w[512]; tok_word(t, w, sizeof(w));
            if (!w[0] || !strcmp(w, ")")) break;
            if (!strcmp(w, ";")) continue;
            /* record as extra input */
            if (ld->nscript_cmds < MAX_SCRIPT_CMDS) {
                LCmd *c = &ld->script_cmds[ld->nscript_cmds++];
                c->type = !strcmp(cmd,"INPUT") ? LCMD_INPUT : LCMD_GROUP;
                snprintf(c->arg1, sizeof(c->arg1), "%s", w);
            }
        }
    } else if (!strcmp(cmd, "MEMORY") || !strcmp(cmd, "PHDRS") ||
               !strcmp(cmd, "SECTIONS")) {
        /* consume the block */
        tok_expect(t, "{");
        int depth = 1;
        while (tok_peek(t) && depth > 0) {
            char w[64]; tok_word(t, w, sizeof(w));
            if (!strcmp(w, "{")) depth++;
            else if (!strcmp(w, "}")) depth--;
        }
    } else if (!strcmp(cmd, "VERSION")) {
        /* version script inline */
        tok_expect(t, "{");
        int depth = 1;
        /* rewind and parse version nodes */
        parse_version_script(ld, t);
        (void)depth;
    } else if (!strcmp(cmd, ";") || !strcmp(cmd, "") ||
               !strcmp(cmd, ")") || !strcmp(cmd, "}")) {
        /* skip */
    } else {
        /* might be: sym = expr ; */
        char w[256]; tok_word(t, w, sizeof(w));
        if (!strcmp(w, "=")) {
            char val[256]; tok_word(t, val, sizeof(val));
            tok_expect(t, ";");
            if (ld->nscript_cmds < MAX_SCRIPT_CMDS) {
                LCmd *c = &ld->script_cmds[ld->nscript_cmds++];
                c->type = LCMD_DEFSYM;
                c->provide = 0;
                snprintf(c->arg1, sizeof(c->arg1), "%s", cmd);
                c->val = (u64)strtoull(val, NULL, 0);
            }
        }
        /* otherwise silently skip unknown */
    }
}

static void parse_script(LD *ld, Tok *t) {
    for (;;) {
        char cmd[256];
        if (!tok_word(t, cmd, sizeof(cmd))) break;
        if (!cmd[0]) break;
        parse_script_cmd(ld, t, cmd);
    }
}

/* ── script_load ─────────────────────────────────────────────────────────── */

void script_load(LD *ld, const char *path) {
    size_t sz;
    u8 *data = read_file(path, &sz);
    if (!data) die("cannot read script '%s'", path);

    if (verbose) fprintf(stderr, "eld: loading script %s\n", path);

    Tok t;
    tok_init(&t, (const char *)data, path);

    /* detect if this is a version script (starts with version name + '{') */
    const char *p2 = t.p;
    skip_ws(&t);
    /* peek: if we see an identifier followed by '{', treat as version script */
    char first[64];
    const char *save = t.p;
    tok_word(&t, first, sizeof(first));
    char second[8];
    tok_word(&t, second, sizeof(second));
    t.p = save;
    t.line = 1;

    if ((!strcmp(second, "{") || first[0] == '{') &&
        strcmp(first, "ENTRY") && strcmp(first, "SECTIONS") &&
        strcmp(first, "OUTPUT_ARCH") && strcmp(first, "OUTPUT_FORMAT") &&
        strcmp(first, "MEMORY") && strcmp(first, "PHDRS") &&
        strcmp(first, "SEARCH_DIR") && strcmp(first, "INPUT") &&
        strcmp(first, "GROUP") && strcmp(first, "EXTERN") &&
        strcmp(first, "PROVIDE") && strcmp(first, "ASSERT") &&
        strcmp(first, "VERSION")) {
        parse_version_script(ld, &t);
    } else {
        parse_script(ld, &t);
    }

    (void)p2;
    free(data);
}

/* ── script_apply_pre ────────────────────────────────────────────────────── */
/* Apply commands that affect symbol/input state before layout */

void script_apply_pre(LD *ld) {
    for (int i = 0; i < ld->nscript_cmds; i++) {
        LCmd *c = &ld->script_cmds[i];
        switch (c->type) {
        case LCMD_ENTRY: {
            /* override entry point symbol name */
            for (int j = 0; j < ld->nsyms; j++) {
                if (!strcmp(ld->syms[j].name, c->arg1)) {
                    ld->entry_sym = j;
                    ld->syms[j].gc_root = 1;
                    break;
                }
            }
            break;
        }
        case LCMD_PROVIDE:
        case LCMD_DEFSYM: {
            int idx = sym_intern(ld, c->arg1);
            Sym *s  = &ld->syms[idx];
            if (c->provide && s->defined) break;
            s->defined    = 1;
            s->value      = c->val;
            s->isec_idx   = -1;
            s->bind       = STB_GLOBAL;
            s->type       = STT_NOTYPE;
            s->gc_root    = 1;
            snprintf(s->src_file, sizeof(s->src_file), "linker script");
            break;
        }
        case LCMD_SEARCH_DIR:
            if (ld->nlib_paths < MAX_LIB_PATHS)
                snprintf(ld->lib_paths[ld->nlib_paths++], 512, "%s", c->arg1);
            break;
        default:
            break;
        }
    }
}

/* ── script_apply_post ───────────────────────────────────────────────────── */
/* Apply ASSERT commands after layout */

void script_apply_post(LD *ld) {
    for (int i = 0; i < ld->nscript_cmds; i++) {
        LCmd *c = &ld->script_cmds[i];
        if (c->type != LCMD_ASSERT) continue;

        /* simple assertion: eval as numeric nonzero = pass */
        /* We support only constant expressions or known symbols here */
        const char *expr = c->arg1;
        const char *msg  = c->arg2;

        /* try to parse as a pure number */
        char *end;
        long long v = strtoll(expr, &end, 0);
        if (*end == 0 || *end == ' ') {
            if (!v) die("linker script ASSERT failed: %s", msg);
        } else {
            /* try as symbol name */
            int found = 0;
            for (int j = 0; j < ld->nsyms; j++) {
                if (!strcmp(ld->syms[j].name, expr)) {
                    found = 1;
                    if (!ld->syms[j].defined || !ld->syms[j].value)
                        die("ASSERT failed (symbol '%s' == 0): %s", expr, msg);
                    break;
                }
            }
            if (!found)
                warn("ASSERT('%s'): symbol not found, skipping", expr);
        }
    }
}

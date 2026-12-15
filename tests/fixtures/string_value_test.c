#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Direct constant string arg to snprintf */
void level0_direct(char *buf, size_t sz, const char *user) {
    snprintf(buf, sz, "LOGIN user=%s pass=hunter2", user);
}

/* String goes through a local pointer variable */
void level1_indirect(char *buf, size_t sz, const char *host) {
    const char *fmt = "CONNECT host=%s port=8080";
    snprintf(buf, sz, fmt, host);
}

/* String passed down a call chain */
static void inner_format(char *buf, size_t sz, const char *fmt, const char *val) {
    snprintf(buf, sz, fmt, val);
}

void level2_callchain(char *buf, size_t sz, const char *domain) {
    inner_format(buf, sz, "AUTH domain=\"%s\" method=NTLM", domain);
}

/* Multiple snprintf calls in one function - each with different format */
void level3_multi_format(char *out, size_t sz, const char *user, const char *pass) {
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "bpalogin user %s", user);
    snprintf(out, sz, "%s password %s", tmp, pass);
}

/* Format string constructed via conditional */
void level4_conditional(char *buf, size_t sz, const char *arg, int use_ssl) {
    if (use_ssl) {
        snprintf(buf, sz, "curl -k https://%s/api", arg);
    } else {
        snprintf(buf, sz, "wget http://%s/data", arg);
    }
}

/* system() with format string - the CWE-78 case */
void level5_command_injection(const char *ip) {
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "ping -c 3 %s", ip);
    system(cmd);
}

/* Deep nesting: sprintf inside helper inside wrapper */
static void exec_cmd(const char *cmd) {
    system(cmd);
}

static void build_and_exec(const char *fmt, const char *arg) {
    char buf[1024];
    snprintf(buf, sizeof(buf), fmt, arg);
    exec_cmd(buf);
}

void level6_deep_injection(const char *filename) {
    build_and_exec("cat /etc/%s | grep root", filename);
}

/* String via global pointer */
static const char *g_query_fmt = "SELECT * FROM users WHERE name='%s'";

void level7_global_string(char *buf, size_t sz, const char *name) {
    snprintf(buf, sz, g_query_fmt, name);
}

/* Multiple args, format string is not arg[0] */
void level8_offset_fmt(int fd, const char *host, int port) {
    char line[256];
    snprintf(line, sizeof(line), "EHLO %s:%d\r\n", host, port);
    write(fd, line, strlen(line));
}

/* Nested snprintf building a compound command */
void level9_compound(const char *user, const char *domain) {
    char inner[256], outer[512];
    snprintf(inner, sizeof(inner), "authserver \"%s\"", domain);
    snprintf(outer, sizeof(outer), "bpalogin user %s %s", user, inner);
    system(outer);
}

/* Function pointer table dispatch with string args */
typedef void (*handler_t)(char *, size_t, const char *);

static void handle_get(char *buf, size_t sz, const char *path) {
    snprintf(buf, sz, "GET %s HTTP/1.1", path);
}

static void handle_post(char *buf, size_t sz, const char *path) {
    snprintf(buf, sz, "POST %s HTTP/1.1", path);
}

static handler_t handlers[] = { handle_get, handle_post };

void level10_vtable(char *buf, size_t sz, int method, const char *path) {
    if (method >= 0 && method < 2) {
        handlers[method](buf, sz, path);
    }
}

int main(int argc, char **argv) {
    char buf[1024];
    if (argc < 2) {
        fprintf(stderr, "usage: %s <input>\n", argv[0]);
        return 1;
    }

    level0_direct(buf, sizeof(buf), argv[1]);
    printf("%s\n", buf);

    level1_indirect(buf, sizeof(buf), argv[1]);
    printf("%s\n", buf);

    level2_callchain(buf, sizeof(buf), argv[1]);
    printf("%s\n", buf);

    level3_multi_format(buf, sizeof(buf), argv[1], "secret");
    printf("%s\n", buf);

    level4_conditional(buf, sizeof(buf), argv[1], argc > 2);
    printf("%s\n", buf);

    level5_command_injection(argv[1]);
    level6_deep_injection(argv[1]);

    level7_global_string(buf, sizeof(buf), argv[1]);
    printf("%s\n", buf);

    level8_offset_fmt(1, argv[1], 25);

    level9_compound(argv[1], "example.com");

    level10_vtable(buf, sizeof(buf), 0, argv[1]);
    printf("%s\n", buf);

    return 0;
}

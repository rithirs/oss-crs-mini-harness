#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define MAX_LINE_LEN 4096
#define HEADER_VAL_CAP 64
#define MAX_BODY_CAP 1024

typedef struct {
    char method[16];
    char path[256];
    char custom_header[HEADER_VAL_CAP];
    size_t content_length;
    char *body;
    int valid;
} HttpRequest;

static void trim_crlf(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) {
        s[--n] = '\0';
    }
}

static int parse_request_line(const char *line, HttpRequest *req) {
    char proto[32];
    if (sscanf(line, "%15s %255s %31s", req->method, req->path, proto) != 3) {
        return -1;
    }
    if (strcmp(req->method, "GET") != 0 && strcmp(req->method, "POST") != 0) {
        return -1;
    }
    if (strncmp(proto, "HTTP/1.", 7) != 0) {
        return -1;
    }
    return 0;
}

static int parse_http_stream(FILE *fp, HttpRequest *req) {
    char line[MAX_LINE_LEN];
    memset(req, 0, sizeof(*req));

    if (!fgets(line, sizeof(line), fp)) {
        return -1;
    }
    trim_crlf(line);
    if (parse_request_line(line, req) != 0) {
        return -1;
    }

    while (fgets(line, sizeof(line), fp)) {
        trim_crlf(line);
        if (line[0] == '\0') {
            break;
        }

        const char *colon = strchr(line, ':');
        if (!colon) {
            return -1;
        }

        size_t name_len = (size_t)(colon - line);
        const char *val = colon + 1;
        while (*val == ' ' || *val == '\t') {
            val++;
        }

        if (name_len == 14 && strncasecmp(line, "Content-Length", 14) == 0) {
            char *endptr = NULL;
            unsigned long long raw_cl = strtoull(val, &endptr, 10);
            if (val == endptr || raw_cl > MAX_BODY_CAP) {
                return -1;
            }
            size_t cl = (size_t)raw_cl;
            if (cl > SIZE_MAX - 1) {
                return -1;
            }
            req->body = (char *)malloc(cl + 1);
            if (!req->body) {
                return -1;
            }
            req->content_length = cl;
        } else if (name_len == 12 && strncasecmp(line, "X-Debug-Note", 12) == 0) {
            size_t vlen = strlen(val);
            if (vlen >= HEADER_VAL_CAP) {
                vlen = HEADER_VAL_CAP - 1;
            }
            memcpy(req->custom_header, val, vlen);
            req->custom_header[vlen] = '\0';
        }
    }

    if (req->content_length > 0 && req->body) {
        size_t nread = fread(req->body, 1, req->content_length, fp);
        req->body[nread] = '\0';
    }

    req->valid = 1;
    return 0;
}

int main(int argc, char **argv) {
    FILE *fp = stdin;
    if (argc > 1) {
        fp = fopen(argv[1], "rb");
        if (!fp) {
            perror("fopen");
            return 2;
        }
    }

    HttpRequest req;
    int rc = parse_http_stream(fp, &req);
    if (fp != stdin) {
        fclose(fp);
    }

    if (rc != 0 || !req.valid) {
        free(req.body);
        fprintf(stderr, "invalid request\n");
        return 1;
    }

    printf("OK method=%s path=%s cl=%zu note_len=%zu\n",
           req.method, req.path, req.content_length, strlen(req.custom_header));
    free(req.body);
    return 0;
}
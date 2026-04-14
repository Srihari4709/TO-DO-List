#define _CRT_SECURE_NO_WARNINGS

#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <ctype.h>

#pragma comment(lib, "Ws2_32.lib")

#define PORT 8080
#define MAX_REQUEST 65536
#define MAX_USERS 128
#define MAX_TODOS 512
#define MAX_SESSIONS 128

#define USERS_FILE "users.db"
#define TODOS_FILE "todos.db"
#define SESSIONS_FILE "sessions.db"
#define TEMPLATE_FILE "index.html"
#define CSS_FILE "style.css"

typedef struct {
    char username[64];
    char password_hash[64];
} User;

typedef struct {
    int id;
    char username[64];
    char title[256];
    char due_date[16];
    char due_time[16];
    int completed;
} Todo;

typedef struct {
    char sid[64];
    char username[64];
    time_t expires_at;
} Session;

typedef struct {
    char *body;
    char *cookie;
    char method[8];
    char path[256];
    int content_length;
} HttpRequest;

static User users[MAX_USERS];
static int user_count = 0;
static Todo todos[MAX_TODOS];
static int todo_count = 0;
static Session sessions[MAX_SESSIONS];
static int session_count = 0;
static int next_todo_id = 1;

static void append_str(char *buffer, size_t capacity, size_t *length, const char *text) {
    size_t text_len = strlen(text);
    if (*length + text_len >= capacity) {
        text_len = capacity - *length - 1;
    }
    if (text_len > 0) {
        memcpy(buffer + *length, text, text_len);
        *length += text_len;
        buffer[*length] = '\0';
    }
}

static void appendf(char *buffer, size_t capacity, size_t *length, const char *format, ...) {
    if (*length >= capacity - 1) {
        return;
    }
    va_list args;
    va_start(args, format);
    int written = vsnprintf(buffer + *length, capacity - *length, format, args);
    va_end(args);
    if (written < 0) {
        return;
    }
    if ((size_t)written >= capacity - *length) {
        *length = capacity - 1;
        buffer[*length] = '\0';
        return;
    }
    *length += (size_t)written;
}

static unsigned long long fnv1a64(const char *text) {
    unsigned long long hash = 1469598103934665603ULL;
    while (*text) {
        hash ^= (unsigned char)*text++;
        hash *= 1099511628211ULL;
    }
    return hash;
}

static void hash_password(const char *password, char out[64]) {
    snprintf(out, 64, "%016llx", fnv1a64(password));
}

static int is_unreserved(unsigned char c) {
    return isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~';
}

static void url_encode(const char *src, char *dst, size_t dst_size) {
    size_t out = 0;
    for (; *src && out + 1 < dst_size; ++src) {
        unsigned char c = (unsigned char)*src;
        if (is_unreserved(c)) {
            dst[out++] = (char)c;
        } else if (c == ' ') {
            if (out + 1 >= dst_size) break;
            dst[out++] = '+';
        } else {
            if (out + 3 >= dst_size) break;
            snprintf(dst + out, dst_size - out, "%%%02X", c);
            out += 3;
        }
    }
    dst[out] = '\0';
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void url_decode(const char *src, char *dst, size_t dst_size) {
    size_t out = 0;
    for (; *src && out + 1 < dst_size; ++src) {
        if (*src == '+') {
            dst[out++] = ' ';
        } else if (*src == '%' && isxdigit((unsigned char)src[1]) && isxdigit((unsigned char)src[2])) {
            int hi = hex_value(src[1]);
            int lo = hex_value(src[2]);
            dst[out++] = (char)((hi << 4) | lo);
            src += 2;
        } else {
            dst[out++] = *src;
        }
    }
    dst[out] = '\0';
}

static void html_escape(const char *src, char *dst, size_t dst_size) {
    size_t out = 0;
    for (; *src && out + 1 < dst_size; ++src) {
        const char *replacement = NULL;
        switch (*src) {
            case '&': replacement = "&amp;"; break;
            case '<': replacement = "&lt;"; break;
            case '>': replacement = "&gt;"; break;
            case '"': replacement = "&quot;"; break;
            case '\'': replacement = "&#39;"; break;
            default: break;
        }
        if (replacement) {
            size_t len = strlen(replacement);
            if (out + len >= dst_size) break;
            memcpy(dst + out, replacement, len);
            out += len;
        } else {
            dst[out++] = *src;
        }
    }
    dst[out] = '\0';
}

static void get_form_value(const char *body, const char *key, char *out, size_t out_size) {
    out[0] = '\0';
    size_t key_len = strlen(key);
    const char *cursor = body;
    while (cursor && *cursor) {
        const char *pair_end = strchr(cursor, '&');
        size_t pair_len = pair_end ? (size_t)(pair_end - cursor) : strlen(cursor);
        if (pair_len > key_len + 1 && strncmp(cursor, key, key_len) == 0 && cursor[key_len] == '=') {
            char encoded[1024];
            if (pair_len - key_len - 1 >= sizeof(encoded)) {
                pair_len = key_len + 1 + sizeof(encoded) - 1;
            }
            memcpy(encoded, cursor + key_len + 1, pair_len - key_len - 1);
            encoded[pair_len - key_len - 1] = '\0';
            url_decode(encoded, out, out_size);
            return;
        }
        if (!pair_end) break;
        cursor = pair_end + 1;
    }
}

static void copy_trimmed(char *text) {
    size_t len = strlen(text);
    while (len > 0 && (text[len - 1] == '\r' || text[len - 1] == '\n' || isspace((unsigned char)text[len - 1]))) {
        text[len - 1] = '\0';
        len--;
    }
}

static int starts_with_ci(const char *text, const char *prefix) {
    while (*prefix) {
        if (tolower((unsigned char)*text) != tolower((unsigned char)*prefix)) {
            return 0;
        }
        text++;
        prefix++;
    }
    return 1;
}

static const char *find_header_value_ci(const char *text, const char *header_name) {
    size_t header_len = strlen(header_name);
    const char *cursor = text;
    while ((cursor = strstr(cursor, "\r\n")) != NULL) {
        cursor += 2;
        if (starts_with_ci(cursor, header_name) && cursor[header_len] == ':') {
            return cursor + header_len + 1;
        }
    }
    return NULL;
}

static User *find_user(const char *username) {
    for (int i = 0; i < user_count; ++i) {
        if (strcmp(users[i].username, username) == 0) {
            return &users[i];
        }
    }
    return NULL;
}

static Todo *find_todo_by_id(int id) {
    for (int i = 0; i < todo_count; ++i) {
        if (todos[i].id == id) {
            return &todos[i];
        }
    }
    return NULL;
}

static int find_todo_index_by_id(int id) {
    for (int i = 0; i < todo_count; ++i) {
        if (todos[i].id == id) {
            return i;
        }
    }
    return -1;
}

static Session *find_session(const char *sid) {
    time_t now = time(NULL);
    for (int i = 0; i < session_count; ++i) {
        if (sessions[i].expires_at < now) {
            continue;
        }
        if (strcmp(sessions[i].sid, sid) == 0) {
            return &sessions[i];
        }
    }
    return NULL;
}

static void purge_expired_sessions(void) {
    time_t now = time(NULL);
    int write_index = 0;
    for (int i = 0; i < session_count; ++i) {
        if (sessions[i].expires_at >= now) {
            if (write_index != i) {
                sessions[write_index] = sessions[i];
            }
            write_index++;
        }
    }
    session_count = write_index;
}

static void remove_session(const char *sid) {
    int index = -1;
    for (int i = 0; i < session_count; ++i) {
        if (strcmp(sessions[i].sid, sid) == 0) {
            index = i;
            break;
        }
    }
    if (index >= 0) {
        for (int i = index; i < session_count - 1; ++i) {
            sessions[i] = sessions[i + 1];
        }
        session_count--;
    }
}

static void generate_session_id(char out[64]) {
    unsigned long long a = (unsigned long long)time(NULL);
    unsigned long long b = (unsigned long long)clock();
    unsigned long long c = (unsigned long long)rand();
    snprintf(out, 64, "%016llx%016llx%016llx", a, b, c);
}

static void save_users(void) {
    FILE *file = fopen(USERS_FILE, "w");
    if (!file) return;
    for (int i = 0; i < user_count; ++i) {
        char encoded_user[256];
        char encoded_hash[256];
        url_encode(users[i].username, encoded_user, sizeof(encoded_user));
        url_encode(users[i].password_hash, encoded_hash, sizeof(encoded_hash));
        fprintf(file, "%s|%s\n", encoded_user, encoded_hash);
    }
    fclose(file);
}

static void save_todos(void) {
    FILE *file = fopen(TODOS_FILE, "w");
    if (!file) return;
    for (int i = 0; i < todo_count; ++i) {
        char encoded_user[256];
        char encoded_title[512];
        char encoded_date[64];
        char encoded_time[64];
        url_encode(todos[i].username, encoded_user, sizeof(encoded_user));
        url_encode(todos[i].title, encoded_title, sizeof(encoded_title));
        url_encode(todos[i].due_date, encoded_date, sizeof(encoded_date));
        url_encode(todos[i].due_time, encoded_time, sizeof(encoded_time));
        fprintf(file, "%d|%s|%s|%s|%s|%d\n", todos[i].id, encoded_user, encoded_title, encoded_date, encoded_time, todos[i].completed);
    }
    fclose(file);
}

static void save_sessions(void) {
    FILE *file = fopen(SESSIONS_FILE, "w");
    if (!file) return;
    for (int i = 0; i < session_count; ++i) {
        char encoded_sid[256];
        char encoded_user[256];
        url_encode(sessions[i].sid, encoded_sid, sizeof(encoded_sid));
        url_encode(sessions[i].username, encoded_user, sizeof(encoded_user));
        fprintf(file, "%s|%s|%lld\n", encoded_sid, encoded_user, (long long)sessions[i].expires_at);
    }
    fclose(file);
}

static void load_users(void) {
    FILE *file = fopen(USERS_FILE, "r");
    if (!file) return;
    char line[512];
    while (fgets(line, sizeof(line), file)) {
        copy_trimmed(line);
        if (!line[0]) continue;
        char *first = strchr(line, '|');
        if (!first) continue;
        *first = '\0';
        char username[64];
        char hash[64];
        url_decode(line, username, sizeof(username));
        url_decode(first + 1, hash, sizeof(hash));
        if (user_count < MAX_USERS) {
            strncpy(users[user_count].username, username, sizeof(users[user_count].username) - 1);
            users[user_count].username[sizeof(users[user_count].username) - 1] = '\0';
            strncpy(users[user_count].password_hash, hash, sizeof(users[user_count].password_hash) - 1);
            users[user_count].password_hash[sizeof(users[user_count].password_hash) - 1] = '\0';
            user_count++;
        }
    }
    fclose(file);
}

static void load_todos(void) {
    FILE *file = fopen(TODOS_FILE, "r");
    if (!file) return;
    char line[1024];
    while (fgets(line, sizeof(line), file)) {
        copy_trimmed(line);
        if (!line[0]) continue;
        char *fields[6] = {0};
        int field_count = 0;
        char *cursor = line;
        while (field_count < 6 && cursor) {
            fields[field_count++] = cursor;
            char *separator = strchr(cursor, '|');
            if (!separator) break;
            *separator = '\0';
            cursor = separator + 1;
        }
        if (field_count < 6 || !fields[5]) continue;
        if (todo_count >= MAX_TODOS) continue;
        todos[todo_count].id = atoi(fields[0]);
        url_decode(fields[1], todos[todo_count].username, sizeof(todos[todo_count].username));
        url_decode(fields[2], todos[todo_count].title, sizeof(todos[todo_count].title));
        url_decode(fields[3], todos[todo_count].due_date, sizeof(todos[todo_count].due_date));
        url_decode(fields[4], todos[todo_count].due_time, sizeof(todos[todo_count].due_time));
        todos[todo_count].completed = atoi(fields[5]);
        if (todos[todo_count].id >= next_todo_id) {
            next_todo_id = todos[todo_count].id + 1;
        }
        todo_count++;
    }
    fclose(file);
}

static void load_sessions(void) {
    FILE *file = fopen(SESSIONS_FILE, "r");
    if (!file) return;
    char line[512];
    while (fgets(line, sizeof(line), file)) {
        copy_trimmed(line);
        if (!line[0]) continue;
        char *first = strchr(line, '|');
        if (!first) continue;
        char *second = strchr(first + 1, '|');
        if (!second) continue;
        *first = *second = '\0';
        if (session_count >= MAX_SESSIONS) continue;
        url_decode(line, sessions[session_count].sid, sizeof(sessions[session_count].sid));
        url_decode(first + 1, sessions[session_count].username, sizeof(sessions[session_count].username));
        sessions[session_count].expires_at = (time_t)strtoll(second + 1, NULL, 10);
        session_count++;
    }
    fclose(file);
    purge_expired_sessions();
    save_sessions();
}

static void load_data(void) {
    srand((unsigned int)time(NULL));
    load_users();
    load_todos();
    load_sessions();
}

static void build_cookie_header(char *header, size_t header_size, const char *sid) {
    snprintf(header, header_size, "Set-Cookie: sid=%s; Path=/; HttpOnly; SameSite=Lax\r\n", sid);
}

static void send_all(SOCKET client, const char *data, size_t length) {
    size_t sent = 0;
    while (sent < length) {
        int chunk = send(client, data + sent, (int)(length - sent), 0);
        if (chunk <= 0) {
            return;
        }
        sent += (size_t)chunk;
    }
}

static void send_response_n(SOCKET client, const char *status, const char *content_type, const char *body, size_t body_len, const char *extra_headers) {
    char header[1024];
    int header_len = snprintf(header, sizeof(header),
                              "HTTP/1.1 %s\r\n"
                              "Content-Type: %s\r\n"
                              "Content-Length: %zu\r\n"
                              "Connection: close\r\n"
                              "%s"
                              "\r\n",
                              status, content_type, body_len, extra_headers ? extra_headers : "");
    if (header_len < 0) return;
    send_all(client, header, (size_t)header_len);
    if (body_len > 0) {
        send_all(client, body, body_len);
    }
}

static void send_response(SOCKET client, const char *status, const char *content_type, const char *body, const char *extra_headers) {
    send_response_n(client, status, content_type, body, strlen(body), extra_headers);
}

static void send_redirect(SOCKET client, const char *location, const char *cookie_header) {
    char header[1024];
    int header_len = snprintf(header, sizeof(header),
                              "HTTP/1.1 302 Found\r\n"
                              "Location: %s\r\n"
                              "%s"
                              "Content-Length: 0\r\n"
                              "Connection: close\r\n\r\n",
                              location, cookie_header ? cookie_header : "");
    if (header_len < 0) return;
    send_all(client, header, (size_t)header_len);
}

static int get_cookie_value(const char *cookie_header, const char *name, char *out, size_t out_size) {
    out[0] = '\0';
    if (!cookie_header) return 0;
    size_t name_len = strlen(name);
    const char *cursor = cookie_header;
    while (*cursor) {
        while (*cursor == ' ' || *cursor == ';') cursor++;
        if (strncmp(cursor, name, name_len) == 0 && cursor[name_len] == '=') {
            cursor += name_len + 1;
            size_t out_len = 0;
            while (*cursor && *cursor != ';' && out_len + 1 < out_size) {
                out[out_len++] = *cursor++;
            }
            out[out_len] = '\0';
            return 1;
        }
        cursor = strchr(cursor, ';');
        if (!cursor) break;
    }
    return 0;
}

static int get_request_user(const HttpRequest *request, char *username, size_t username_size) {
    char sid[128];
    if (!get_cookie_value(request->cookie, "sid", sid, sizeof(sid))) {
        return 0;
    }
    purge_expired_sessions();
    Session *session = find_session(sid);
    if (!session) return 0;
    strncpy(username, session->username, username_size - 1);
    username[username_size - 1] = '\0';
    return 1;
}

static void create_session(const char *username, char *cookie_header, size_t cookie_header_size) {
    purge_expired_sessions();
    if (session_count >= MAX_SESSIONS) {
        session_count = MAX_SESSIONS - 1;
    }
    Session *session = &sessions[session_count++];
    generate_session_id(session->sid);
    strncpy(session->username, username, sizeof(session->username) - 1);
    session->username[sizeof(session->username) - 1] = '\0';
    session->expires_at = time(NULL) + 60 * 60 * 24;
    build_cookie_header(cookie_header, cookie_header_size, session->sid);
    save_sessions();
}

static char *read_text_file(const char *file_path, size_t *out_len) {
    FILE *file = fopen(file_path, "rb");
    if (!file) return NULL;
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return NULL;
    }
    long size = ftell(file);
    if (size < 0) {
        fclose(file);
        return NULL;
    }
    rewind(file);
    char *buffer = (char *)malloc((size_t)size + 1);
    if (!buffer) {
        fclose(file);
        return NULL;
    }
    size_t read_count = fread(buffer, 1, (size_t)size, file);
    fclose(file);
    buffer[read_count] = '\0';
    if (out_len) {
        *out_len = read_count;
    }
    return buffer;
}

static char *replace_token(const char *source, const char *token, const char *value) {
    const char *pos = strstr(source, token);
    if (!pos) {
        char *copy = (char *)malloc(strlen(source) + 1);
        if (!copy) return NULL;
        strcpy(copy, source);
        return copy;
    }

    size_t before_len = (size_t)(pos - source);
    size_t token_len = strlen(token);
    size_t value_len = strlen(value);
    size_t after_len = strlen(pos + token_len);

    char *result = (char *)malloc(before_len + value_len + after_len + 1);
    if (!result) return NULL;

    memcpy(result, source, before_len);
    memcpy(result + before_len, value, value_len);
    memcpy(result + before_len + value_len, pos + token_len, after_len);
    result[before_len + value_len + after_len] = '\0';
    return result;
}

static char *wrap_with_template(const char *title, const char *body_class, const char *content) {
    size_t template_len = 0;
    char *template_text = read_text_file(TEMPLATE_FILE, &template_len);
    (void)template_len;
    if (!template_text) {
        return NULL;
    }

    char *step1 = replace_token(template_text, "{{TITLE}}", title);
    free(template_text);
    if (!step1) return NULL;

    char *step2 = replace_token(step1, "{{BODY_CLASS}}", body_class);
    free(step1);
    if (!step2) return NULL;

    char *step3 = replace_token(step2, "{{CONTENT}}", content);
    free(step2);
    return step3;
}

static time_t parse_due_time(const char *date, const char *clock_text) {
    int year = 0, month = 0, day = 0, hour = 0, minute = 0;
    if (sscanf(date, "%d-%d-%d", &year, &month, &day) != 3) return (time_t)-1;
    if (sscanf(clock_text, "%d:%d", &hour, &minute) != 2) return (time_t)-1;
    struct tm tm_value;
    memset(&tm_value, 0, sizeof(tm_value));
    tm_value.tm_year = year - 1900;
    tm_value.tm_mon = month - 1;
    tm_value.tm_mday = day;
    tm_value.tm_hour = hour;
    tm_value.tm_min = minute;
    tm_value.tm_sec = 0;
    tm_value.tm_isdst = -1;
    return mktime(&tm_value);
}

static void build_login_content(char *out, size_t out_size, const char *message) {
    size_t len = 0;
    append_str(out, out_size, &len, "<section class='login-shell'>");
    append_str(out, out_size, &len,
               "<article class='card hero'><h1>Todo reminder app</h1>"
               "<p>Create an account, sign in, and keep reminder tasks with date and time.</p>"
               "<div class='badges'><span class='badge'>Login</span><span class='badge'>Register</span><span class='badge'>Date</span><span class='badge'>Time</span></div>"
               "</article><article class='card'>");

    if (message && message[0]) {
        char escaped[512];
        html_escape(message, escaped, sizeof(escaped));
        appendf(out, out_size, &len, "<div class='message'>%s</div>", escaped);
    }

    append_str(out, out_size, &len,
               "<div class='columns'><section><h2>Sign in</h2><form method='post' action='/login'>"
               "<label>Username</label><input name='username' required>"
               "<label>Password</label><input type='password' name='password' required>"
               "<p><button type='submit'>Login</button></p></form></section>"
               "<section><h2>Create account</h2><form method='post' action='/register'>"
               "<label>Username</label><input name='username' required>"
               "<label>Password</label><input type='password' name='password' required>"
               "<p><button type='submit'>Register</button></p></form></section></div></article></section>");
}

static void build_app_content(char *out, size_t out_size, const char *username) {
    size_t len = 0;
    char escaped_user[128];
    html_escape(username, escaped_user, sizeof(escaped_user));

    appendf(out, out_size, &len,
            "<section class='top'><article class='card welcome'><h1>Welcome, %s</h1><p>Add reminders with date and time.</p></article><a class='logout' href='/logout'>Logout</a></section>",
            escaped_user);
    append_str(out, out_size, &len,
               "<section class='grid'><article class='card'><h2>New reminder</h2><form method='post' action='/add'>"
               "<label>Task title</label><input name='title' maxlength='255' required>"
               "<label>Reminder date</label><input type='date' name='due_date' required>"
               "<label>Reminder time</label><input type='time' name='due_time' required>"
               "<p><button type='submit'>Add reminder</button></p></form></article>"
               "<article class='card'><h2>Your reminders</h2><div class='todos'>");

    int shown = 0;
    time_t now = time(NULL);
    for (int i = 0; i < todo_count; ++i) {
        if (strcmp(todos[i].username, username) != 0) continue;
        shown = 1;
        char escaped_title[512];
        html_escape(todos[i].title, escaped_title, sizeof(escaped_title));
        time_t due = parse_due_time(todos[i].due_date, todos[i].due_time);
        int overdue = (todos[i].completed == 0 && due != (time_t)-1 && due <= now);

        appendf(out, out_size, &len, "<article class='todo%s'>", todos[i].completed ? " done" : "");
        appendf(out, out_size, &len, "<strong>%s</strong>", escaped_title);
        appendf(out, out_size, &len, "<div class='meta'><span class='pill'>Due %s at %s</span>", todos[i].due_date, todos[i].due_time);
        if (todos[i].completed) {
            append_str(out, out_size, &len, "<span class='pill done'>Completed</span>");
        } else if (overdue) {
            append_str(out, out_size, &len, "<span class='pill overdue'>Overdue</span>");
        } else {
            append_str(out, out_size, &len, "<span class='pill'>Active</span>");
        }
        append_str(out, out_size, &len, "</div><div class='actions'>");
        appendf(out, out_size, &len,
                "<form method='post' action='/toggle'><input type='hidden' name='id' value='%d'><button type='submit'>%s</button></form>",
                todos[i].id, todos[i].completed ? "Reopen" : "Complete");
        appendf(out, out_size, &len,
                "<form method='post' action='/delete'><input type='hidden' name='id' value='%d'><button type='submit'>Delete</button></form>",
                todos[i].id);
        append_str(out, out_size, &len, "</div></article>");
    }

    if (!shown) {
        append_str(out, out_size, &len, "<div class='empty'>No reminders yet. Add your first reminder.</div>");
    }

    append_str(out, out_size, &len, "</div></article></section>");
}

static void send_template_page(SOCKET client, const char *title, const char *body_class, const char *content) {
    char *page = wrap_with_template(title, body_class, content);
    if (!page) {
        const char *fallback = "Template file index.html not found.";
        send_response(client, "500 Internal Server Error", "text/plain; charset=utf-8", fallback, "");
        return;
    }
    send_response(client, "200 OK", "text/html; charset=utf-8", page, "");
    free(page);
}

static void send_css_file(SOCKET client) {
    size_t css_len = 0;
    char *css = read_text_file(CSS_FILE, &css_len);
    if (!css) {
        const char *fallback = "CSS file style.css not found.";
        send_response(client, "404 Not Found", "text/plain; charset=utf-8", fallback, "");
        return;
    }
    send_response_n(client, "200 OK", "text/css; charset=utf-8", css, css_len, "");
    free(css);
}

static int read_http_request(SOCKET client, char *buffer, size_t buffer_size) {
    size_t total = 0;
    buffer[0] = '\0';
    int headers_complete = 0;
    int content_length = 0;
    size_t expected_total = 0;
    while (total + 1 < buffer_size) {
        int received = recv(client, buffer + total, (int)(buffer_size - total - 1), 0);
        if (received <= 0) {
            return 0;
        }
        total += (size_t)received;
        buffer[total] = '\0';
        if (!headers_complete) {
            char *marker = strstr(buffer, "\r\n\r\n");
            if (marker) {
                headers_complete = 1;
                expected_total = (size_t)(marker - buffer + 4);
                const char *content_length_line = find_header_value_ci(buffer, "Content-Length");
                if (content_length_line) {
                    while (*content_length_line == ' ') content_length_line++;
                    content_length = atoi(content_length_line);
                }
                expected_total += (size_t)content_length;
                if (total >= expected_total) {
                    return 1;
                }
            }
        } else if (total >= expected_total) {
            return 1;
        }
    }
    return 1;
}

static void parse_request(char *raw, HttpRequest *request) {
    memset(request, 0, sizeof(*request));
    char *headers_end = strstr(raw, "\r\n\r\n");
    char *body = headers_end ? headers_end + 4 : raw + strlen(raw);
    if (headers_end) {
        *headers_end = '\0';
    }
    request->body = body;
    request->content_length = (int)strlen(body);
    char *line_end = strstr(raw, "\r\n");
    if (line_end) {
        *line_end = '\0';
    }
    sscanf(raw, "%7s %255s", request->method, request->path);
    request->method[sizeof(request->method) - 1] = '\0';
    request->path[sizeof(request->path) - 1] = '\0';

    char *header_line = line_end ? line_end + 2 : NULL;
    while (header_line && *header_line) {
        char *next = strstr(header_line, "\r\n");
        if (next) {
            *next = '\0';
        }
        if (starts_with_ci(header_line, "Cookie") && header_line[6] == ':') {
            char *value = header_line + 7;
            while (*value == ' ') value++;
            request->cookie = value;
        }
        if (next) {
            header_line = next + 2;
        } else {
            break;
        }
    }
}

static void handle_register(SOCKET client, const HttpRequest *request) {
    char username[64];
    char password[256];
    get_form_value(request->body, "username", username, sizeof(username));
    get_form_value(request->body, "password", password, sizeof(password));
    copy_trimmed(username);
    copy_trimmed(password);

    if (!username[0] || !password[0]) {
        char content[MAX_REQUEST];
        build_login_content(content, sizeof(content), "Username and password are required.");
        send_template_page(client, "Todo Reminder", "login", content);
        return;
    }
    if (find_user(username)) {
        char content[MAX_REQUEST];
        build_login_content(content, sizeof(content), "That username already exists.");
        send_template_page(client, "Todo Reminder", "login", content);
        return;
    }
    if (user_count >= MAX_USERS) {
        char content[MAX_REQUEST];
        build_login_content(content, sizeof(content), "User storage is full.");
        send_template_page(client, "Todo Reminder", "login", content);
        return;
    }

    User *user = &users[user_count++];
    strncpy(user->username, username, sizeof(user->username) - 1);
    user->username[sizeof(user->username) - 1] = '\0';
    hash_password(password, user->password_hash);
    save_users();

    char cookie_header[256] = "";
    create_session(username, cookie_header, sizeof(cookie_header));
    send_redirect(client, "/app", cookie_header);
}

static void handle_login(SOCKET client, const HttpRequest *request) {
    char username[64];
    char password[256];
    get_form_value(request->body, "username", username, sizeof(username));
    get_form_value(request->body, "password", password, sizeof(password));

    User *user = find_user(username);
    char hashed[64];
    hash_password(password, hashed);
    if (!user || strcmp(user->password_hash, hashed) != 0) {
        char content[MAX_REQUEST];
        build_login_content(content, sizeof(content), "Invalid username or password.");
        send_template_page(client, "Todo Reminder", "login", content);
        return;
    }

    char cookie_header[256] = "";
    create_session(username, cookie_header, sizeof(cookie_header));
    send_redirect(client, "/app", cookie_header);
}

static void handle_add(SOCKET client, const HttpRequest *request, const char *username) {
    char title[256];
    char due_date[32];
    char due_time[32];
    get_form_value(request->body, "title", title, sizeof(title));
    get_form_value(request->body, "due_date", due_date, sizeof(due_date));
    get_form_value(request->body, "due_time", due_time, sizeof(due_time));

    if (!title[0] || !due_date[0] || !due_time[0]) {
        send_redirect(client, "/app", NULL);
        return;
    }
    if (todo_count >= MAX_TODOS) {
        send_redirect(client, "/app", NULL);
        return;
    }

    Todo *todo = &todos[todo_count++];
    todo->id = next_todo_id++;
    strncpy(todo->username, username, sizeof(todo->username) - 1);
    todo->username[sizeof(todo->username) - 1] = '\0';
    strncpy(todo->title, title, sizeof(todo->title) - 1);
    todo->title[sizeof(todo->title) - 1] = '\0';
    strncpy(todo->due_date, due_date, sizeof(todo->due_date) - 1);
    todo->due_date[sizeof(todo->due_date) - 1] = '\0';
    strncpy(todo->due_time, due_time, sizeof(todo->due_time) - 1);
    todo->due_time[sizeof(todo->due_time) - 1] = '\0';
    todo->completed = 0;
    save_todos();

    send_redirect(client, "/app", NULL);
}

static void handle_toggle(SOCKET client, const HttpRequest *request, const char *username) {
    char id_text[32];
    get_form_value(request->body, "id", id_text, sizeof(id_text));
    int id = atoi(id_text);
    Todo *todo = find_todo_by_id(id);
    if (todo && strcmp(todo->username, username) == 0) {
        todo->completed = !todo->completed;
        save_todos();
    }
    send_redirect(client, "/app", NULL);
}

static void handle_delete(SOCKET client, const HttpRequest *request, const char *username) {
    char id_text[32];
    get_form_value(request->body, "id", id_text, sizeof(id_text));
    int id = atoi(id_text);
    int index = find_todo_index_by_id(id);
    if (index >= 0 && strcmp(todos[index].username, username) == 0) {
        for (int i = index; i < todo_count - 1; ++i) {
            todos[i] = todos[i + 1];
        }
        todo_count--;
        save_todos();
    }
    send_redirect(client, "/app", NULL);
}

static void handle_request(SOCKET client) {
    char raw[MAX_REQUEST];
    if (!read_http_request(client, raw, sizeof(raw))) {
        return;
    }

    HttpRequest request;
    parse_request(raw, &request);

    char username[64];
    int authenticated = get_request_user(&request, username, sizeof(username));

    if (strcmp(request.method, "GET") == 0 && strcmp(request.path, "/style.css") == 0) {
        send_css_file(client);
        return;
    }

    if (strcmp(request.method, "GET") == 0 && (strcmp(request.path, "/") == 0 || strcmp(request.path, "/login") == 0)) {
        char content[MAX_REQUEST];
        build_login_content(content, sizeof(content), "");
        send_template_page(client, "Todo Reminder", "login", content);
        return;
    }

    if (strcmp(request.method, "GET") == 0 && strcmp(request.path, "/app") == 0) {
        if (!authenticated) {
            send_redirect(client, "/login", NULL);
            return;
        }
        char content[MAX_REQUEST];
        build_app_content(content, sizeof(content), username);
        send_template_page(client, "Your Todo Reminders", "app", content);
        return;
    }

    if (strcmp(request.method, "GET") == 0 && strcmp(request.path, "/logout") == 0) {
        char sid[128];
        if (get_cookie_value(request.cookie, "sid", sid, sizeof(sid))) {
            remove_session(sid);
            save_sessions();
        }
        send_redirect(client, "/login", NULL);
        return;
    }

    if (strcmp(request.method, "POST") == 0 && strcmp(request.path, "/register") == 0) {
        handle_register(client, &request);
        return;
    }
    if (strcmp(request.method, "POST") == 0 && strcmp(request.path, "/login") == 0) {
        handle_login(client, &request);
        return;
    }
    if (strcmp(request.method, "POST") == 0 && strcmp(request.path, "/add") == 0) {
        if (!authenticated) {
            send_redirect(client, "/login", NULL);
            return;
        }
        handle_add(client, &request, username);
        return;
    }
    if (strcmp(request.method, "POST") == 0 && strcmp(request.path, "/toggle") == 0) {
        if (!authenticated) {
            send_redirect(client, "/login", NULL);
            return;
        }
        handle_toggle(client, &request, username);
        return;
    }
    if (strcmp(request.method, "POST") == 0 && strcmp(request.path, "/delete") == 0) {
        if (!authenticated) {
            send_redirect(client, "/login", NULL);
            return;
        }
        handle_delete(client, &request, username);
        return;
    }

    const char *not_found = "Page not found";
    send_response(client, "404 Not Found", "text/plain; charset=utf-8", not_found, "");
}

int main(void) {
    load_data();

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }

    SOCKET server = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (server == INVALID_SOCKET) {
        fprintf(stderr, "socket failed\n");
        WSACleanup();
        return 1;
    }

    BOOL reuse = 1;
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(PORT);

    if (bind(server, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) {
        fprintf(stderr, "bind failed\n");
        closesocket(server);
        WSACleanup();
        return 1;
    }

    if (listen(server, 16) == SOCKET_ERROR) {
        fprintf(stderr, "listen failed\n");
        closesocket(server);
        WSACleanup();
        return 1;
    }

    printf("Todo reminder server running on http://localhost:%d/\n", PORT);
    printf("Press Ctrl+C to stop.\n");

    while (1) {
        struct sockaddr_in client_addr;
        int client_len = sizeof(client_addr);
        SOCKET client = accept(server, (struct sockaddr *)&client_addr, &client_len);
        if (client == INVALID_SOCKET) {
            continue;
        }
        handle_request(client);
        closesocket(client);
    }

    closesocket(server);
    WSACleanup();
    return 0;
}

#include "http_conn.h"

#include <mysql/mysql.h>
#include <fstream>
#include <sstream>
#include <vector>
#include <algorithm>
#include <cctype>
#include <sstream>
#include <cstdlib>

//定义http响应的一些状态信息
const char *ok_200_title = "OK";
const char *error_400_title = "Bad Request";
const char *error_400_form = "Your request has bad syntax or is inherently impossible to staisfy.\n";
const char *error_403_title = "Forbidden";
const char *error_403_form = "You do not have permission to get file form this server.\n";
const char *error_404_title = "Not Found";
const char *error_404_form = "The requested file was not found on this server.\n";
const char *error_500_title = "Internal Error";
const char *error_500_form = "There was an unusual problem serving the request file.\n";

static std::string g_api_response;
static std::map<std::string, std::string> g_tokens;
locker m_lock;
map<string, string> users;

void http_conn::initmysql_result(connection_pool *connPool)
{
    //先从连接池中取一个连接
    MYSQL *mysql = NULL;
    connectionRAII mysqlcon(&mysql, connPool);

    //在user表中检索username，passwd数据，浏览器端输入
    if (mysql_query(mysql, "SELECT username,passwd FROM user"))
    {
        LOG_ERROR("SELECT error:%s\n", mysql_error(mysql));
    }

    //从表中检索完整的结果集
    MYSQL_RES *result = mysql_store_result(mysql);

    //返回结果集中的列数
    int num_fields = mysql_num_fields(result);

    //返回所有字段结构的数组
    MYSQL_FIELD *fields = mysql_fetch_fields(result);

    //从结果集中获取下一行，将对应的用户名和密码，存入map中
    while (MYSQL_ROW row = mysql_fetch_row(result))
    {
        string temp1(row[0]);
        string temp2(row[1]);
        users[temp1] = temp2;
    }
}

//对文件描述符设置非阻塞
int setnonblocking(int fd)
{
    int old_option = fcntl(fd, F_GETFL);
    int new_option = old_option | O_NONBLOCK;
    fcntl(fd, F_SETFL, new_option);
    return old_option;
}

//将内核事件表注册读事件，ET模式，选择开启EPOLLONESHOT
void addfd(int epollfd, int fd, bool one_shot, int TRIGMode)
{
    epoll_event event;
    event.data.fd = fd;

    if (1 == TRIGMode)
        event.events = EPOLLIN | EPOLLET | EPOLLRDHUP;
    else
        event.events = EPOLLIN | EPOLLRDHUP;

    if (one_shot)
        event.events |= EPOLLONESHOT;
    epoll_ctl(epollfd, EPOLL_CTL_ADD, fd, &event);
    setnonblocking(fd);
}

//从内核时间表删除描述符
void removefd(int epollfd, int fd)
{
    epoll_ctl(epollfd, EPOLL_CTL_DEL, fd, 0);
    close(fd);
}

//将事件重置为EPOLLONESHOT
void modfd(int epollfd, int fd, int ev, int TRIGMode)
{
    epoll_event event;
    event.data.fd = fd;

    if (1 == TRIGMode)
        event.events = ev | EPOLLET | EPOLLONESHOT | EPOLLRDHUP;
    else
        event.events = ev | EPOLLONESHOT | EPOLLRDHUP;

    epoll_ctl(epollfd, EPOLL_CTL_MOD, fd, &event);
}

int http_conn::m_user_count = 0;
int http_conn::m_epollfd = -1;

//关闭连接，关闭一个连接，客户总量减一
void http_conn::close_conn(bool real_close)
{
    if (real_close && (m_sockfd != -1))
    {
        printf("close %d\n", m_sockfd);
        removefd(m_epollfd, m_sockfd);
        m_sockfd = -1;
        m_user_count--;
    }
}

//初始化连接,外部调用初始化套接字地址
void http_conn::init(int sockfd, const sockaddr_in &addr, char *root, int TRIGMode,
                     int close_log, string user, string passwd, string sqlname, connection_pool *connPool)
{
    m_sockfd = sockfd;
    m_address = addr;

    addfd(m_epollfd, sockfd, true, m_TRIGMode);
    m_user_count++;

    //当浏览器出现连接重置时，可能是网站根目录出错或http响应格式出错或者访问的文件中内容完全为空
    doc_root = root;
    m_TRIGMode = TRIGMode;
    m_close_log = close_log;
    m_connPool = connPool;

    strcpy(sql_user, user.c_str());
    strcpy(sql_passwd, passwd.c_str());
    strcpy(sql_name, sqlname.c_str());

    init();
}

//初始化新接受的连接
//check_state默认为分析请求行状态
void http_conn::init()
{
    mysql = NULL;
    bytes_to_send = 0;
    bytes_have_send = 0;
    m_check_state = CHECK_STATE_REQUESTLINE;
    m_linger = false;
    m_method = GET;
    m_url = 0;
    m_version = 0;
    m_content_length = 0;
    m_host = 0;
    m_start_line = 0;
    m_checked_idx = 0;
    m_read_idx = 0;
    m_write_idx = 0;
    cgi = 0;
    m_state = 0;
    timer_flag = 0;
    improv = 0;

    memset(m_read_buf, '\0', READ_BUFFER_SIZE);
    memset(m_write_buf, '\0', WRITE_BUFFER_SIZE);
    memset(m_real_file, '\0', FILENAME_LEN);
}

//从状态机，用于分析出一行内容
//返回值为行的读取状态，有LINE_OK,LINE_BAD,LINE_OPEN
http_conn::LINE_STATUS http_conn::parse_line()
{
    char temp;
    for (; m_checked_idx < m_read_idx; ++m_checked_idx)
    {
        temp = m_read_buf[m_checked_idx];
        if (temp == '\r')
        {
            if ((m_checked_idx + 1) == m_read_idx)
                return LINE_OPEN;
            else if (m_read_buf[m_checked_idx + 1] == '\n')
            {
                m_read_buf[m_checked_idx++] = '\0';
                m_read_buf[m_checked_idx++] = '\0';
                return LINE_OK;
            }
            return LINE_BAD;
        }
        else if (temp == '\n')
        {
            if (m_checked_idx > 1 && m_read_buf[m_checked_idx - 1] == '\r')
            {
                m_read_buf[m_checked_idx - 1] = '\0';
                m_read_buf[m_checked_idx++] = '\0';
                return LINE_OK;
            }
            return LINE_BAD;
        }
    }
    return LINE_OPEN;
}

//循环读取客户数据，直到无数据可读或对方关闭连接
//非阻塞ET工作模式下，需要一次性将数据读完
bool http_conn::read_once()
{
    if (m_read_idx >= READ_BUFFER_SIZE)
    {
        return false;
    }
    int bytes_read = 0;

    //LT读取数据
    if (0 == m_TRIGMode)
    {
        bytes_read = recv(m_sockfd, m_read_buf + m_read_idx, READ_BUFFER_SIZE - m_read_idx, 0);
        m_read_idx += bytes_read;

        if (bytes_read <= 0)
        {
            return false;
        }

        return true;
    }
    //ET读数据
    else
    {
        while (true)
        {
            bytes_read = recv(m_sockfd, m_read_buf + m_read_idx, READ_BUFFER_SIZE - m_read_idx, 0);
            if (bytes_read == -1)
            {
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                    break;
                return false;
            }
            else if (bytes_read == 0)
            {
                return false;
            }
            m_read_idx += bytes_read;
        }
        return true;
    }
}

//解析http请求行，获得请求方法，目标url及http版本号
http_conn::HTTP_CODE http_conn::parse_request_line(char *text)
{
    m_url = strpbrk(text, " \t");
    if (!m_url)
    {
        return BAD_REQUEST;
    }
    *m_url++ = '\0';
    char *method = text;
    if (strcasecmp(method, "GET") == 0)
        m_method = GET;
    else if (strcasecmp(method, "POST") == 0)
    {
        m_method = POST;
        cgi = 1;
    }
    else
        return BAD_REQUEST;
    m_url += strspn(m_url, " \t");
    m_version = strpbrk(m_url, " \t");
    if (!m_version)
        return BAD_REQUEST;
    *m_version++ = '\0';
    m_version += strspn(m_version, " \t");
    if (strcasecmp(m_version, "HTTP/1.1") != 0)
        return BAD_REQUEST;
    if (strncasecmp(m_url, "http://", 7) == 0)
    {
        m_url += 7;
        m_url = strchr(m_url, '/');
    }

    if (strncasecmp(m_url, "https://", 8) == 0)
    {
        m_url += 8;
        m_url = strchr(m_url, '/');
    }

    if (!m_url || m_url[0] != '/')
        return BAD_REQUEST;
    //当url为/时，显示判断界面
    if (strlen(m_url) == 1)
        strcat(m_url, "judge.html");
    m_check_state = CHECK_STATE_HEADER;
    return NO_REQUEST;
}

//解析http请求的一个头部信息
http_conn::HTTP_CODE http_conn::parse_headers(char *text)
{
    if (text[0] == '\0')
    {
        if (m_content_length != 0)
        {
            m_check_state = CHECK_STATE_CONTENT;
            return NO_REQUEST;
        }
        return GET_REQUEST;
    }
    else if (strncasecmp(text, "Connection:", 11) == 0)
    {
        text += 11;
        text += strspn(text, " \t");
        if (strcasecmp(text, "keep-alive") == 0)
        {
            m_linger = true;
        }
    }
    else if (strncasecmp(text, "Content-length:", 15) == 0)
    {
        text += 15;
        text += strspn(text, " \t");
        m_content_length = atol(text);
    }
    else if (strncasecmp(text, "Host:", 5) == 0)
    {
        text += 5;
        text += strspn(text, " \t");
        m_host = text;
    }
    else
    {
        LOG_INFO("oop!unknow header: %s", text);
    }
    return NO_REQUEST;
}

//判断http请求是否被完整读入
http_conn::HTTP_CODE http_conn::parse_content(char *text)
{
    if (m_read_idx >= (m_content_length + m_checked_idx))
    {
        text[m_content_length] = '\0';
        //POST请求中最后为输入的用户名和密码
        m_string = text;
        return GET_REQUEST;
    }
    return NO_REQUEST;
}

http_conn::HTTP_CODE http_conn::process_read()
{
    LINE_STATUS line_status = LINE_OK;
    HTTP_CODE ret = NO_REQUEST;
    char *text = 0;

    while ((m_check_state == CHECK_STATE_CONTENT && line_status == LINE_OK) || ((line_status = parse_line()) == LINE_OK))
    {
        text = get_line();
        m_start_line = m_checked_idx;
        LOG_INFO("%s", text);
        switch (m_check_state)
        {
        case CHECK_STATE_REQUESTLINE:
        {
            ret = parse_request_line(text);
            if (ret == BAD_REQUEST)
                return BAD_REQUEST;
            break;
        }
        case CHECK_STATE_HEADER:
        {
            ret = parse_headers(text);
            if (ret == BAD_REQUEST)
                return BAD_REQUEST;
            else if (ret == GET_REQUEST)
            {
                return do_request();
            }
            break;
        }
        case CHECK_STATE_CONTENT:
        {
            ret = parse_content(text);
            if (ret == GET_REQUEST)
                return do_request();
            line_status = LINE_OPEN;
            break;
        }
        default:
            return INTERNAL_ERROR;
        }
    }
    return NO_REQUEST;
}

http_conn::HTTP_CODE http_conn::do_request()
{
    std::string url = m_url ? m_url : "";
    if (url.rfind("/api/", 0) == 0)
    {
        return handle_api_request() ? FILE_REQUEST : INTERNAL_ERROR;
    }

    strcpy(m_real_file, doc_root);
    int len = strlen(doc_root);
    const char *p = strrchr(m_url, '/');

    if (cgi == 1 && p && (*(p + 1) == '2' || *(p + 1) == '3'))
    {
        char *m_url_real = (char *)malloc(sizeof(char) * 200);
        strcpy(m_url_real, "/");
        strcat(m_url_real, m_url + 2);
        strncpy(m_real_file + len, m_url_real, FILENAME_LEN - len - 1);
        free(m_url_real);

        char name[100], password[100];
        int i;
        for (i = 5; m_string[i] != '&'; ++i) name[i - 5] = m_string[i];
        name[i - 5] = '\0';
        int j = 0;
        for (i = i + 10; m_string[i] != '\0'; ++i, ++j) password[j] = m_string[i];
        password[j] = '\0';

        if (*(p + 1) == '3')
        {
            char *sql_insert = (char *)malloc(sizeof(char) * 200);
            strcpy(sql_insert, "INSERT INTO user(username, passwd) VALUES(");
            strcat(sql_insert, "'");
            strcat(sql_insert, name);
            strcat(sql_insert, "', '");
            strcat(sql_insert, password);
            strcat(sql_insert, "')");

            if (users.find(name) == users.end())
            {
                m_lock.lock();
                int res = mysql_query(mysql, sql_insert);
                users.insert(pair<string, string>(name, password));
                m_lock.unlock();
                if (!res) strcpy(m_url, "/log.html"); else strcpy(m_url, "/registerError.html");
            }
            else strcpy(m_url, "/registerError.html");
        }
        else if (*(p + 1) == '2')
        {
            if (users.find(name) != users.end() && users[name] == password) strcpy(m_url, "/welcome.html");
            else strcpy(m_url, "/logError.html");
        }
    }

    if (p && *(p + 1) == '0') { strcpy(m_real_file + len, "/register.html"); }
    else if (p && *(p + 1) == '1') { strcpy(m_real_file + len, "/log.html"); }
    else if (p && *(p + 1) == '5') { strcpy(m_real_file + len, "/picture.html"); }
    else if (p && *(p + 1) == '6') { strcpy(m_real_file + len, "/video.html"); }
    else if (p && *(p + 1) == '7') { strcpy(m_real_file + len, "/fans.html"); }
    else if (url.rfind("/api/", 0) == 0) { strcpy(m_real_file + len, "/welcome.html"); }
    else strncpy(m_real_file + len, m_url, FILENAME_LEN - len - 1);

    if (stat(m_real_file, &m_file_stat) < 0) return NO_RESOURCE;
    if (!(m_file_stat.st_mode & S_IROTH)) return FORBIDDEN_REQUEST;
    if (S_ISDIR(m_file_stat.st_mode)) return BAD_REQUEST;

    int fd = open(m_real_file, O_RDONLY);
    m_file_address = (char *)mmap(0, m_file_stat.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    return FILE_REQUEST;
}
void http_conn::unmap()
{
    if (m_file_address)
    {
        munmap(m_file_address, m_file_stat.st_size);
        m_file_address = 0;
    }
}
static std::string trim_copy(const std::string &s)
{
    size_t b = 0, e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

static std::string json_escape(const std::string &input)
{
    std::string out;
    out.reserve(input.size() + 8);
    for (char ch : input)
    {
        switch (ch)
        {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default: out += ch; break;
        }
    }
    return out;
}

static int from_hex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static std::string url_decode(const std::string &s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i)
    {
        if (s[i] == '%' && i + 2 < s.size())
        {
            int hi = from_hex(s[i + 1]);
            int lo = from_hex(s[i + 2]);
            if (hi >= 0 && lo >= 0)
            {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        if (s[i] == '+')
        {
            out.push_back(' ');
            continue;
        }
        out.push_back(s[i]);
    }
    return out;
}

static std::string get_query_param(const std::string &body, const std::string &key)
{
    std::string pattern = key + "=";
    size_t pos = body.find(pattern);
    if (pos == std::string::npos) return "";
    pos += pattern.size();
    size_t end = body.find('&', pos);
    return url_decode(body.substr(pos, end == std::string::npos ? std::string::npos : end - pos));
}

static std::string sql_escape(MYSQL *mysql, const std::string &input)
{
    if (!mysql) return input;
    std::string out;
    out.resize(input.size() * 2 + 1);
    unsigned long len = mysql_real_escape_string(mysql, &out[0], input.c_str(), input.size());
    out.resize(len);
    return out;
}

bool http_conn::write()
{
    int temp = 0;

    if (bytes_to_send == 0)
    {
        modfd(m_epollfd, m_sockfd, EPOLLIN, m_TRIGMode);
        init();
        return true;
    }

    while (1)
    {
        temp = writev(m_sockfd, m_iv, m_iv_count);

        if (temp < 0)
        {
            if (errno == EAGAIN)
            {
                modfd(m_epollfd, m_sockfd, EPOLLOUT, m_TRIGMode);
                return true;
            }
            unmap();
            return false;
        }

        bytes_have_send += temp;
        bytes_to_send -= temp;
        if (bytes_have_send >= m_iv[0].iov_len)
        {
            m_iv[0].iov_len = 0;
            m_iv[1].iov_base = m_file_address + (bytes_have_send - m_write_idx);
            m_iv[1].iov_len = bytes_to_send;
        }
        else
        {
            m_iv[0].iov_base = m_write_buf + bytes_have_send;
            m_iv[0].iov_len = m_iv[0].iov_len - bytes_have_send;
        }

        if (bytes_to_send <= 0)
        {
            unmap();
            modfd(m_epollfd, m_sockfd, EPOLLIN, m_TRIGMode);

            if (m_linger)
            {
                init();
                return true;
            }
            else
            {
                return false;
            }
        }
    }
}
bool http_conn::add_response(const char *format, ...)
{
    if (m_write_idx >= WRITE_BUFFER_SIZE)
        return false;
    va_list arg_list;
    va_start(arg_list, format);
    int len = vsnprintf(m_write_buf + m_write_idx, WRITE_BUFFER_SIZE - 1 - m_write_idx, format, arg_list);
    if (len >= (WRITE_BUFFER_SIZE - 1 - m_write_idx))
    {
        va_end(arg_list);
        return false;
    }
    m_write_idx += len;
    va_end(arg_list);

    LOG_INFO("request:%s", m_write_buf);

    return true;
}
bool http_conn::add_status_line(int status, const char *title)
{
    return add_response("%s %d %s\r\n", "HTTP/1.1", status, title);
}
bool http_conn::add_headers(int content_len, const char *content_type)
{
    return add_content_length(content_len) && add_content_type(content_type) && add_linger() &&
           add_blank_line();
}
bool http_conn::add_content_length(int content_len)
{
    return add_response("Content-Length:%d\r\n", content_len);
}
bool http_conn::add_content_type(const char *content_type)
{
    return add_response("Content-Type:%s\r\n", content_type);
}
bool http_conn::add_linger()
{
    return add_response("Connection:%s\r\n", (m_linger == true) ? "keep-alive" : "close");
}
bool http_conn::add_blank_line()
{
    return add_response("%s", "\r\n");
}
bool http_conn::add_content(const char *content)
{
    return add_response("%s", content);
}

bool http_conn::handle_api_response(const char *json, int status, const char *content_type)
{
    add_status_line(status, ok_200_title);
    add_headers(strlen(json), content_type);
    if (!add_content(json)) return false;
    m_iv[0].iov_base = m_write_buf;
    m_iv[0].iov_len = m_write_idx;
    m_iv_count = 1;
    bytes_to_send = m_write_idx;
    return true;
}

bool http_conn::process_write(HTTP_CODE ret)
{
    switch (ret)
    {
    case INTERNAL_ERROR:
    {
        add_status_line(500, error_500_title);
        add_headers(strlen(error_500_form));
        if (!add_content(error_500_form))
            return false;
        break;
    }
    case BAD_REQUEST:
    {
        add_status_line(404, error_404_title);
        add_headers(strlen(error_404_form));
        if (!add_content(error_404_form))
            return false;
        break;
    }
    case FORBIDDEN_REQUEST:
    {
        add_status_line(403, error_403_title);
        add_headers(strlen(error_403_form));
        if (!add_content(error_403_form))
            return false;
        break;
    }
    case FILE_REQUEST:
    {
        if (m_url && strncmp(m_url, "/api/", 5) == 0)
        {
            m_iv[0].iov_base = m_write_buf;
            m_iv[0].iov_len = m_write_idx;
            m_iv_count = 1;
            bytes_to_send = m_write_idx;
            return true;
        }
        add_status_line(200, ok_200_title);
        if (m_file_stat.st_size != 0)
        {
            add_headers(m_file_stat.st_size);
            m_iv[0].iov_base = m_write_buf;
            m_iv[0].iov_len = m_write_idx;
            m_iv[1].iov_base = m_file_address;
            m_iv[1].iov_len = m_file_stat.st_size;
            m_iv_count = 2;
            bytes_to_send = m_write_idx + m_file_stat.st_size;
            return true;
        }
        else
        {
            const char *ok_string = "<html><body></body></html>";
            add_headers(strlen(ok_string));
            if (!add_content(ok_string))
                return false;
        }
    }
    default:
        return false;
    }
    m_iv[0].iov_base = m_write_buf;
    m_iv[0].iov_len = m_write_idx;
    m_iv_count = 1;
    bytes_to_send = m_write_idx;
    return true;
}
bool http_conn::json_escape_append(std::string &dst, const char *src)
{
    if (!src) return false;
    dst += json_escape(src);
    return true;
}

bool http_conn::handle_api_request()
{
    if (!m_connPool)
    {
        return false;
    }
    connectionRAII mysqlcon(&mysql, m_connPool);
    return route_restaurant_api();
}

static std::string make_token(const std::string &user, const std::string &role)
{
    return user + ":" + role + ":token";
}

static bool require_admin(const std::string &body)
{
    std::string token = get_query_param(body, "token");
    return token.find(":admin:token") != std::string::npos;
}

static bool require_token(const std::string &body, const std::string &expected_role = "")
{
    std::string token = get_query_param(body, "token");
    if (token.empty()) return false;
    auto it = g_tokens.find(token);
    if (it == g_tokens.end()) return false;
    if (!expected_role.empty() && it->second != expected_role) return false;
    return true;
}

static std::string get_url_param(const std::string &url, const std::string &key)
{
    size_t qpos = url.find('?');
    if (qpos == std::string::npos) return "";
    std::string qs = url.substr(qpos + 1);
    std::string pattern = key + "=";
    size_t pos = qs.find(pattern);
    if (pos == std::string::npos) return "";
    pos += pattern.size();
    size_t end = qs.find('&', pos);
    return qs.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
}

bool http_conn::route_restaurant_api()
{
    std::string full_url = m_url ? m_url : "";
    std::string path = full_url;
    size_t qpos = path.find('?');
    if (qpos != std::string::npos) path = path.substr(0, qpos);
    std::string body = m_string ? m_string : "";
    std::string method = (m_method == POST) ? "POST" : "GET";

    if (path == "/api/ping")
    {
        g_api_response = "{\"ok\":true,\"message\":\"pong\"}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/menu")
    {
        std::string category_sql = "SELECT id, name, sort_order FROM category ORDER BY sort_order ASC, id ASC";
        std::string dish_sql = "SELECT id, category_id, name, price, image_url, description, status FROM dish WHERE status=1 ORDER BY id ASC";
        std::string cat_json = "[";
        bool first = true;
        if (mysql_query(mysql, category_sql.c_str()) == 0)
        {
            MYSQL_RES *result = mysql_store_result(mysql);
            MYSQL_ROW row;
            while ((row = mysql_fetch_row(result)))
            {
                if (!first) cat_json += ",";
                first = false;
                cat_json += "{\"id\":" + std::string(row[0]) + ",\"name\":\"" + json_escape(row[1]) + "\",\"sort_order\":" + std::string(row[2] ? row[2] : "0") + "}";
            }
            mysql_free_result(result);
        }
        cat_json += "]";
        std::string dish_json = "[";
        first = true;
        if (mysql_query(mysql, dish_sql.c_str()) == 0)
        {
            MYSQL_RES *result = mysql_store_result(mysql);
            MYSQL_ROW row;
            while ((row = mysql_fetch_row(result)))
            {
                if (!first) dish_json += ",";
                first = false;
                dish_json += "{\"id\":" + std::string(row[0]) + ",\"category_id\":" + std::string(row[1]) + ",\"name\":\"" + json_escape(row[2]) + "\",\"price\":" + std::string(row[3]) + ",\"image_url\":\"" + json_escape(row[4] ? row[4] : "") + "\",\"description\":\"" + json_escape(row[5] ? row[5] : "") + "\",\"status\":" + std::string(row[6]) + "}";
            }
            mysql_free_result(result);
        }
        dish_json += "]";
        g_api_response = "{\"ok\":true,\"categories\":" + cat_json + ",\"dishes\":" + dish_json + "}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/cart/add")
    {
        std::string dish_id = get_query_param(body, "dish_id");
        std::string qty = get_query_param(body, "qty");
        std::string user_id = get_query_param(body, "user_id");
        std::string sql = "INSERT INTO cart(user_id, dish_id, qty) VALUES(" + (user_id.empty() ? "0" : user_id) + "," + (dish_id.empty() ? "0" : dish_id) + "," + (qty.empty() ? "1" : qty) + ") ON DUPLICATE KEY UPDATE qty=qty+VALUES(qty)";
        if (mysql_query(mysql, sql.c_str()) != 0)
        {
            g_api_response = std::string("{\"ok\":false,\"error\":\"") + json_escape(mysql_error(mysql)) + "\"}";
            return handle_api_response(g_api_response.c_str(), 500, "application/json");
        }
        g_api_response = "{\"ok\":true,\"message\":\"cart updated\"}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/cart/remove")
    {
        std::string dish_id = get_query_param(body, "dish_id");
        std::string user_id = get_query_param(body, "user_id");
        std::string sql = "DELETE FROM cart WHERE user_id=" + (user_id.empty() ? "0" : user_id) + " AND dish_id=" + (dish_id.empty() ? "0" : dish_id);
        if (mysql_query(mysql, sql.c_str()) != 0)
        {
            g_api_response = std::string("{\"ok\":false,\"error\":\"") + json_escape(mysql_error(mysql)) + "\"}";
            return handle_api_response(g_api_response.c_str(), 500, "application/json");
        }
        g_api_response = "{\"ok\":true,\"message\":\"cart item removed\"}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/cart/clear")
    {
        std::string user_id = get_query_param(body, "user_id");
        std::string sql = "DELETE FROM cart WHERE user_id=" + (user_id.empty() ? "0" : user_id);
        if (mysql_query(mysql, sql.c_str()) != 0)
        {
            g_api_response = std::string("{\"ok\":false,\"error\":\"") + json_escape(mysql_error(mysql)) + "\"}";
            return handle_api_response(g_api_response.c_str(), 500, "application/json");
        }
        g_api_response = "{\"ok\":true,\"message\":\"cart cleared\"}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/cart/list")
    {
        std::string user_id = get_query_param(body, "user_id");
        std::string sql = "SELECT c.dish_id, d.name, c.qty, d.price, (c.qty*d.price) AS subtotal FROM cart c JOIN dish d ON c.dish_id=d.id WHERE c.user_id=" + (user_id.empty() ? "0" : user_id);
        std::string items = "[";
        double total = 0.0;
        bool first = true;
        if (mysql_query(mysql, sql.c_str()) == 0)
        {
            MYSQL_RES *result = mysql_store_result(mysql);
            MYSQL_ROW row;
            while ((row = mysql_fetch_row(result)))
            {
                if (!first) items += ",";
                first = false;
                total += atof(row[4] ? row[4] : "0");
                items += "{\"dish_id\":" + std::string(row[0]) + ",\"name\":\"" + json_escape(row[1]) + "\",\"qty\":" + std::string(row[2]) + ",\"price\":" + std::string(row[3]) + ",\"subtotal\":" + std::string(row[4]) + "}";
            }
            mysql_free_result(result);
        }
        items += "]";
        g_api_response = std::string("{\"ok\":true,\"items\":") + items + ",\"total\":" + std::to_string(total) + "}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/order/create")
    {
        std::string table_no = get_query_param(body, "table_no");
        if (table_no.empty()) table_no = get_url_param(full_url, "table_no");
        if (table_no.empty()) table_no = "1";
        std::string user_id = get_query_param(body, "user_id");
        if (user_id.empty()) user_id = get_url_param(full_url, "user_id");
        std::string dish_ids = get_query_param(body, "dish_ids");
        std::string qtys = get_query_param(body, "qtys");
        std::string prices = get_query_param(body, "prices");
        std::string names = get_query_param(body, "names");
        std::string order_no = "ORD" + std::to_string(time(NULL));
        std::string table_sql = "SELECT id FROM restaurant_table WHERE table_no='" + sql_escape(mysql, table_no) + "' LIMIT 1";
        long table_id = 0;
        if (mysql_query(mysql, table_sql.c_str()) == 0)
        {
            MYSQL_RES *result = mysql_store_result(mysql);
            MYSQL_ROW row = mysql_fetch_row(result);
            if (row && row[0]) table_id = atol(row[0]);
            mysql_free_result(result);
        }
        if (table_id == 0)
        {
            g_api_response = std::string("{\"ok\":false,\"error\":\"table_not_found:\"") + json_escape(table_no) + "\"}";
            return handle_api_response(g_api_response.c_str(), 400, "application/json");
        }
        if (dish_ids.empty() || qtys.empty() || prices.empty())
        {
            g_api_response = "{\"ok\":false,\"error\":\"empty_items\"}";
            return handle_api_response(g_api_response.c_str(), 400, "application/json");
        }
        mysql_query(mysql, "START TRANSACTION");
        std::string sql = "INSERT INTO order_main(order_no, user_id, table_id, status, total_amount) VALUES('" + order_no + "'," + (user_id.empty() ? "NULL" : user_id) + "," + std::to_string(table_id) + ", 'created',0)";
        if (mysql_query(mysql, sql.c_str()) != 0)
        {
            mysql_query(mysql, "ROLLBACK");
            g_api_response = std::string("{\"ok\":false,\"error\":\"") + json_escape(mysql_error(mysql)) + "\"}";
            return handle_api_response(g_api_response.c_str(), 500, "application/json");
        }
        long order_id = (long)mysql_insert_id(mysql);
        auto split = [](const std::string &s, char delim){ std::vector<std::string> out; std::stringstream ss(s); std::string item; while (std::getline(ss, item, delim)) out.push_back(item); return out; };
        std::vector<std::string> ids = split(dish_ids, ',');
        std::vector<std::string> qv = split(qtys, ',');
        std::vector<std::string> pv = split(prices, ',');
        std::vector<std::string> nv = split(names, '|');
        if (ids.empty() || qv.empty() || pv.empty())
        {
            mysql_query(mysql, "ROLLBACK");
            g_api_response = "{\"ok\":false,\"error\":\"no_items_parsed\"}";
            return handle_api_response(g_api_response.c_str(), 400, "application/json");
        }
        double total = 0.0;
        for (size_t i = 0; i < ids.size() && i < qv.size() && i < pv.size(); ++i)
        {
            long dish_id = atol(ids[i].c_str());
            long qty = atol(qv[i].c_str());
            double price = atof(pv[i].c_str());
            double subtotal = price * qty;
            total += subtotal;
            std::string item_sql = "INSERT INTO order_item(order_id, dish_id, qty, price, subtotal) VALUES(" + std::to_string(order_id) + "," + std::to_string(dish_id) + "," + std::to_string(qty) + "," + std::to_string(price) + "," + std::to_string(subtotal) + ")";
            if (mysql_query(mysql, item_sql.c_str()) != 0)
            {
                mysql_query(mysql, "ROLLBACK");
                g_api_response = std::string("{\"ok\":false,\"error\":\"") + json_escape(mysql_error(mysql)) + "\"}";
                return handle_api_response(g_api_response.c_str(), 500, "application/json");
            }
        }
        std::string total_sql = "UPDATE order_main SET total_amount=" + std::to_string(total) + " WHERE id=" + std::to_string(order_id);
        mysql_query(mysql, total_sql.c_str());
        std::string table_busy_sql = "UPDATE restaurant_table SET status=1 WHERE id=" + std::to_string(table_id);
        mysql_query(mysql, table_busy_sql.c_str());
        std::string clear_sql = std::string("DELETE FROM cart WHERE user_id=") + (user_id.empty() ? "0" : user_id);
        mysql_query(mysql, clear_sql.c_str());
        mysql_query(mysql, "COMMIT");
        g_api_response = std::string("{\"ok\":true,\"order_no\":\"") + order_no + "\",\"table_no\":\"" + json_escape(table_no) + "\",\"status\":\"created\"}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/order/list")
    {
        std::string sql = "SELECT o.id, o.order_no, o.status, o.total_amount, t.table_no, o.created_at FROM order_main o LEFT JOIN restaurant_table t ON o.table_id=t.id ORDER BY o.id DESC LIMIT 50";
        std::string orders = "[";
        bool first = true;
        long row_count = 0;
        std::string sql_error_msg;
        if (mysql_query(mysql, sql.c_str()) == 0)
        {
            MYSQL_RES *result = mysql_store_result(mysql);
            MYSQL_ROW row;
            while ((row = mysql_fetch_row(result)))
            {
                ++row_count;
                if (!first) orders += ",";
                first = false;
                long oid = row[0] ? atol(row[0]) : 0;
                std::string items = "[]";
                std::string item_sql = "SELECT d.name, oi.qty, oi.price, oi.subtotal FROM order_item oi JOIN dish d ON oi.dish_id=d.id WHERE oi.order_id=" + std::to_string(oid);
                if (mysql_query(mysql, item_sql.c_str()) == 0)
                {
                    MYSQL_RES *item_res = mysql_store_result(mysql);
                    MYSQL_ROW item_row;
                    std::string item_json = "[";
                    bool first_item = true;
                    while ((item_row = mysql_fetch_row(item_res)))
                    {
                        if (!first_item) item_json += ",";
                        first_item = false;
                        item_json += "{\"name\":\"" + json_escape(item_row[0]) + "\",\"qty\":" + std::string(item_row[1] ? item_row[1] : "0") + ",\"price\":" + std::string(item_row[2] ? item_row[2] : "0") + ",\"subtotal\":" + std::string(item_row[3] ? item_row[3] : "0") + "}";
                    }
                    mysql_free_result(item_res);
                    item_json += "]";
                    items = item_json;
                }
                orders += "{\"id\":" + std::string(row[0]) + ",\"order_no\":\"" + json_escape(row[1]) + "\",\"status\":\"" + json_escape(row[2]) + "\",\"total\":" + std::string(row[3] ? row[3] : "0") + ",\"table_no\":\"" + json_escape(row[4] ? row[4] : "") + "\",\"created_at\":\"" + json_escape(row[5] ? row[5] : "") + "\",\"items\":" + items + "}";
            }
            mysql_free_result(result);
        }
        else
        {
            sql_error_msg = mysql_error(mysql);
        }
        orders += "]";
        std::string debug = std::string("\"debug\":{\"sql\":\"") + json_escape(sql) + "\",\"row_count\":" + std::to_string(row_count) + ",\"mysql_error\":\"" + json_escape(sql_error_msg) + "\"}";
        g_api_response = std::string("{\"ok\":true,\"orders\":") + orders + "," + debug + "}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/admin/orders")
    {
        std::string sql = "SELECT o.id, o.order_no, o.status, o.total_amount, t.table_no, o.created_at FROM order_main o LEFT JOIN restaurant_table t ON o.table_id=t.id ORDER BY o.id DESC LIMIT 50";
        std::string orders = "[";
        bool first = true;
        long row_count = 0;
        std::string sql_error_msg;
        if (mysql_query(mysql, sql.c_str()) == 0)
        {
            MYSQL_RES *result = mysql_store_result(mysql);
            MYSQL_ROW row;
            while ((row = mysql_fetch_row(result)))
            {
                ++row_count;
                if (!first) orders += ",";
                first = false;
                long oid = row[0] ? atol(row[0]) : 0;
                std::string items = "[]";
                std::string item_sql = "SELECT d.name, oi.qty, oi.price, oi.subtotal FROM order_item oi JOIN dish d ON oi.dish_id=d.id WHERE oi.order_id=" + std::to_string(oid);
                if (mysql_query(mysql, item_sql.c_str()) == 0)
                {
                    MYSQL_RES *item_res = mysql_store_result(mysql);
                    MYSQL_ROW item_row;
                    std::string item_json = "[";
                    bool first_item = true;
                    while ((item_row = mysql_fetch_row(item_res)))
                    {
                        if (!first_item) item_json += ",";
                        first_item = false;
                        item_json += "{\"name\":\"" + json_escape(item_row[0]) + "\",\"qty\":" + std::string(item_row[1] ? item_row[1] : "0") + ",\"price\":" + std::string(item_row[2] ? item_row[2] : "0") + ",\"subtotal\":" + std::string(item_row[3] ? item_row[3] : "0") + "}";
                    }
                    mysql_free_result(item_res);
                    item_json += "]";
                    items = item_json;
                }
                orders += "{\"id\":" + std::string(row[0]) + ",\"order_no\":\"" + json_escape(row[1]) + "\",\"status\":\"" + json_escape(row[2]) + "\",\"total\":" + std::string(row[3] ? row[3] : "0") + ",\"table_no\":\"" + json_escape(row[4] ? row[4] : "") + "\",\"created_at\":\"" + json_escape(row[5] ? row[5] : "") + "\",\"items\":" + items + "}";
            }
            mysql_free_result(result);
        }
        else
        {
            sql_error_msg = mysql_error(mysql);
        }
        orders += "]";
        std::string debug = std::string("\"debug\":{\"sql\":\"") + json_escape(sql) + "\",\"row_count\":" + std::to_string(row_count) + ",\"mysql_error\":\"" + json_escape(sql_error_msg) + "\"}";
        g_api_response = std::string("{\"ok\":true,\"orders\":") + orders + "," + debug + "}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/order/detail")
    {
        std::string order_id = get_query_param(body, "order_id");
        if (order_id.empty())
        {
            g_api_response = "{\"ok\":false,\"error\":\"missing_order_id\"}";
            return handle_api_response(g_api_response.c_str(), 400, "application/json");
        }
        std::string head_sql = "SELECT o.order_no, o.status, o.total_amount, t.table_no, o.created_at FROM order_main o LEFT JOIN restaurant_table t ON o.table_id=t.id WHERE o.id=" + order_id + " LIMIT 1";
        if (mysql_query(mysql, head_sql.c_str()) != 0)
        {
            g_api_response = std::string("{\"ok\":false,\"error\":\"") + json_escape(mysql_error(mysql)) + "\"}";
            return handle_api_response(g_api_response.c_str(), 500, "application/json");
        }
        MYSQL_RES *head_res = mysql_store_result(mysql);
        MYSQL_ROW head_row = mysql_fetch_row(head_res);
        if (!head_row)
        {
            mysql_free_result(head_res);
            g_api_response = "{\"ok\":false,\"error\":\"not_found\"}";
            return handle_api_response(g_api_response.c_str(), 404, "application/json");
        }
        std::string item_sql = "SELECT d.name, oi.qty, oi.price, oi.subtotal FROM order_item oi JOIN dish d ON oi.dish_id=d.id WHERE oi.order_id=" + order_id;
        std::string items = "[";
        bool first_item = true;
        if (mysql_query(mysql, item_sql.c_str()) == 0)
        {
            MYSQL_RES *item_res = mysql_store_result(mysql);
            MYSQL_ROW item_row;
            while ((item_row = mysql_fetch_row(item_res)))
            {
                if (!first_item) items += ",";
                first_item = false;
                items += "{\"name\":\"" + json_escape(item_row[0]) + "\",\"qty\":" + std::string(item_row[1] ? item_row[1] : "0") + ",\"price\":" + std::string(item_row[2] ? item_row[2] : "0") + ",\"subtotal\":" + std::string(item_row[3] ? item_row[3] : "0") + "}";
            }
            mysql_free_result(item_res);
        }
        items += "]";
        g_api_response = std::string("{\"ok\":true,\"order\":{\"id\":" + order_id + ",\"order_no\":\"" + json_escape(head_row[0]) + "\",\"status\":\"" + json_escape(head_row[1]) + "\",\"total\":" + std::string(head_row[2] ? head_row[2] : "0") + ",\"table_no\":\"" + json_escape(head_row[3] ? head_row[3] : "") + "\",\"created_at\":\"" + json_escape(head_row[4] ? head_row[4] : "") + "\",\"items\":") + items + "}}";
        mysql_free_result(head_res);
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/admin/dishes")
    {
        if (!require_admin(body))
        {
            g_api_response = "{\"ok\":false,\"error\":\"forbidden\"}";
            return handle_api_response(g_api_response.c_str(), 403, "application/json");
        }
        std::string action = get_query_param(body, "action");
        if (method == "POST" && action == "upsert")
        {
            std::string id = get_query_param(body, "id");
            std::string category_id = get_query_param(body, "category_id");
            std::string name = get_query_param(body, "name");
            std::string price = get_query_param(body, "price");
            std::string status = get_query_param(body, "status");
            std::string sql;
            if (id.empty())
                sql = "INSERT INTO dish(category_id, name, price, status) VALUES(" + (category_id.empty() ? "1" : category_id) + ", '" + sql_escape(mysql, name) + "', " + (price.empty() ? "0" : price) + ", " + (status.empty() ? "1" : status) + ")";
            else
                sql = "UPDATE dish SET category_id=" + (category_id.empty() ? "1" : category_id) + ", name='" + sql_escape(mysql, name) + "', price=" + (price.empty() ? "0" : price) + ", status=" + (status.empty() ? "1" : status) + " WHERE id=" + id;
            if (mysql_query(mysql, sql.c_str()) != 0)
            {
                g_api_response = std::string("{\"ok\":false,\"error\":\"") + json_escape(mysql_error(mysql)) + "\"}";
                return handle_api_response(g_api_response.c_str(), 500, "application/json");
            }
            g_api_response = "{\"ok\":true,\"message\":\"dish saved\"}";
            return handle_api_response(g_api_response.c_str(), 200, "application/json");
        }
        if (method == "POST" && action == "delete")
        {
            std::string id = get_query_param(body, "id");
            std::string sql = "DELETE FROM dish WHERE id=" + (id.empty() ? "0" : id);
            if (mysql_query(mysql, sql.c_str()) != 0)
            {
                g_api_response = std::string("{\"ok\":false,\"error\":\"") + json_escape(mysql_error(mysql)) + "\"}";
                return handle_api_response(g_api_response.c_str(), 500, "application/json");
            }
            g_api_response = "{\"ok\":true,\"message\":\"dish deleted\"}";
            return handle_api_response(g_api_response.c_str(), 200, "application/json");
        }
        std::string sql = "SELECT id, category_id, name, price, status FROM dish ORDER BY id DESC LIMIT 100";
        std::string dishes = "[";
        bool first = true;
        if (mysql_query(mysql, sql.c_str()) == 0)
        {
            MYSQL_RES *result = mysql_store_result(mysql);
            MYSQL_ROW row;
            while ((row = mysql_fetch_row(result)))
            {
                if (!first) dishes += ",";
                first = false;
                dishes += "{\"id\":" + std::string(row[0]) + ",\"category_id\":" + std::string(row[1]) + ",\"name\":\"" + json_escape(row[2]) + "\",\"price\":" + std::string(row[3]) + ",\"status\":" + std::string(row[4]) + "}";
            }
            mysql_free_result(result);
        }
        dishes += "]";
        g_api_response = std::string("{\"ok\":true,\"dishes\":") + dishes + "}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/admin/tables")
    {
        if (!require_admin(body))
        {
            g_api_response = "{\"ok\":false,\"error\":\"forbidden\"}";
            return handle_api_response(g_api_response.c_str(), 403, "application/json");
        }
        std::string action = get_query_param(body, "action");
        if (method == "POST" && action == "upsert")
        {
            std::string table_no = get_query_param(body, "table_no");
            std::string status = get_query_param(body, "status");
            std::string capacity = get_query_param(body, "capacity");
            std::string sql = "INSERT INTO restaurant_table(table_no, status, capacity) VALUES('" + sql_escape(mysql, table_no) + "'," + (status.empty() ? "0" : status) + "," + (capacity.empty() ? "4" : capacity) + ") ON DUPLICATE KEY UPDATE status=VALUES(status), capacity=VALUES(capacity)";
            if (mysql_query(mysql, sql.c_str()) != 0)
            {
                g_api_response = std::string("{\"ok\":false,\"error\":\"") + json_escape(mysql_error(mysql)) + "\"}";
                return handle_api_response(g_api_response.c_str(), 500, "application/json");
            }
            g_api_response = "{\"ok\":true,\"message\":\"table saved\"}";
            return handle_api_response(g_api_response.c_str(), 200, "application/json");
        }
        std::string sql = "SELECT table_no, status, capacity FROM restaurant_table ORDER BY id ASC";
        std::string tables = "[";
        bool first = true;
        if (mysql_query(mysql, sql.c_str()) == 0)
        {
            MYSQL_RES *result = mysql_store_result(mysql);
            MYSQL_ROW row;
            while ((row = mysql_fetch_row(result)))
            {
                if (!first) tables += ",";
                first = false;
                tables += "{\"table_no\":\"" + json_escape(row[0]) + "\",\"status\":" + std::string(row[1]) + ",\"capacity\":" + std::string(row[2]) + "}";
            }
            mysql_free_result(result);
        }
        tables += "]";
        g_api_response = std::string("{\"ok\":true,\"tables\":") + tables + "}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/admin/table/update")
    {
        if (!require_admin(body))
        {
            g_api_response = "{\"ok\":false,\"error\":\"forbidden\"}";
            return handle_api_response(g_api_response.c_str(), 403, "application/json");
        }
        std::string table_no = get_query_param(body, "table_no");
        std::string status = get_query_param(body, "status");
        std::string capacity = get_query_param(body, "capacity");
        std::string sql = "UPDATE restaurant_table SET status=" + (status.empty() ? "0" : status) + ", capacity=" + (capacity.empty() ? "4" : capacity) + " WHERE table_no='" + sql_escape(mysql, table_no) + "'";
        if (mysql_query(mysql, sql.c_str()) != 0)
        {
            g_api_response = std::string("{\"ok\":false,\"error\":\"") + json_escape(mysql_error(mysql)) + "\"}";
            return handle_api_response(g_api_response.c_str(), 500, "application/json");
        }
        g_api_response = "{\"ok\":true,\"message\":\"table updated\"}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/admin/order/update")
    {
        if (!require_admin(body))
        {
            g_api_response = "{\"ok\":false,\"error\":\"forbidden\"}";
            return handle_api_response(g_api_response.c_str(), 403, "application/json");
        }
        std::string order_no = get_query_param(body, "order_no");
        std::string status = get_query_param(body, "status");
        std::string sql = "UPDATE order_main SET status='" + sql_escape(mysql, status.empty() ? "preparing" : status) + "' WHERE order_no='" + sql_escape(mysql, order_no) + "'";
        if (mysql_query(mysql, sql.c_str()) != 0)
        {
            g_api_response = std::string("{\"ok\":false,\"error\":\"") + json_escape(mysql_error(mysql)) + "\"}";
            return handle_api_response(g_api_response.c_str(), 500, "application/json");
        }
        g_api_response = "{\"ok\":true,\"message\":\"order updated\"}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/admin/order/detail")
    {
        if (!require_admin(body))
        {
            g_api_response = "{\"ok\":false,\"error\":\"forbidden\"}";
            return handle_api_response(g_api_response.c_str(), 403, "application/json");
        }
        std::string order_no = get_query_param(body, "order_no");
        std::string sql = "SELECT o.order_no, o.status, o.total_amount, t.table_no FROM order_main o LEFT JOIN restaurant_table t ON o.table_id=t.id WHERE o.order_no='" + sql_escape(mysql, order_no) + "' LIMIT 1";
        if (mysql_query(mysql, sql.c_str()) != 0)
        {
            g_api_response = std::string("{\"ok\":false,\"error\":\"") + json_escape(mysql_error(mysql)) + "\"}";
            return handle_api_response(g_api_response.c_str(), 500, "application/json");
        }
        MYSQL_RES *result = mysql_store_result(mysql);
        MYSQL_ROW row = mysql_fetch_row(result);
        std::string detail = "{}";
        if (row)
        {
            detail = std::string("{\"order_no\":\"") + json_escape(row[0]) + "\",\"status\":\"" + json_escape(row[1]) + "\",\"total\":" + std::string(row[2] ? row[2] : "0") + ",\"table_no\":\"" + json_escape(row[3] ? row[3] : "") + "\"}";
        }
        mysql_free_result(result);
        g_api_response = std::string("{\"ok\":true,\"order\":") + detail + "}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/auth/login")
    {
        std::string user = get_query_param(body, "user");
        std::string password = get_query_param(body, "password");
        std::string sql = "SELECT id, role FROM user WHERE username='" + sql_escape(mysql, user) + "' AND passwd='" + sql_escape(mysql, password) + "' LIMIT 1";
        bool ok = false;
        std::string role = "customer";
        if (mysql_query(mysql, sql.c_str()) == 0)
        {
            MYSQL_RES *result = mysql_store_result(mysql);
            MYSQL_ROW row = mysql_fetch_row(result);
            if (row)
            {
                ok = true;
                if (row[1]) role = row[1];
            }
            mysql_free_result(result);
        }
        std::string token = ok ? make_token(user.empty() ? "guest" : user, role) : "";
        g_api_response = std::string("{\"ok\":") + (ok ? "true" : "false") + ",\"token\":\"" + json_escape(token) + "\",\"role\":\"" + role + "\"}";
        if (ok) g_tokens[token] = role;
        return handle_api_response(g_api_response.c_str(), ok ? 200 : 401, "application/json");
    }
    if (path == "/api/auth/register")
    {
        std::string user = get_query_param(body, "user");
        std::string password = get_query_param(body, "password");
        std::string phone = get_query_param(body, "phone");
        if (user.empty() || password.empty())
        {
            g_api_response = "{\"ok\":false,\"error\":\"missing_field\"}";
            return handle_api_response(g_api_response.c_str(), 400, "application/json");
        }
        std::string sql = "INSERT INTO user(username, passwd, role, phone) VALUES('" + sql_escape(mysql, user) + "', '" + sql_escape(mysql, password) + "', 'customer', '" + sql_escape(mysql, phone) + "')";
        if (mysql_query(mysql, sql.c_str()) != 0)
        {
            g_api_response = std::string("{\"ok\":false,\"error\":\"") + json_escape(mysql_error(mysql)) + "\"}";
            return handle_api_response(g_api_response.c_str(), 500, "application/json");
        }
        g_api_response = "{\"ok\":true,\"message\":\"registered\"}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/ai/recommend")
    {
        g_api_response = "{\"ok\":true,\"provider\":\"placeholder\",\"api_key\":\"DEMO_AI_KEY_2026\",\"recommendations\":[{\"dish_id\":101,\"name\":\"宫保鸡丁\"},{\"dish_id\":301,\"name\":\"可乐\"}]}";
        return handle_api_response(g_api_response.c_str(), 200, "application/json");
    }
    if (path == "/api/auth/token/validate")
    {
        std::string token = get_query_param(body, "token");
        bool ok = g_tokens.find(token) != g_tokens.end();
        std::string role = ok ? g_tokens[token] : "guest";
        g_api_response = std::string("{\"ok\":") + (ok ? "true" : "false") + ",\"role\":\"" + role + "\"}";
        return handle_api_response(g_api_response.c_str(), ok ? 200 : 401, "application/json");
    }


    g_api_response = "{\"ok\":false,\"error\":\"unknown_api\"}";
    return handle_api_response(g_api_response.c_str(), 404);
}

void http_conn::process()
{
    HTTP_CODE read_ret = process_read();
    if (read_ret == NO_REQUEST)
    {
        modfd(m_epollfd, m_sockfd, EPOLLIN, m_TRIGMode);
        return;
    }
    bool write_ret = process_write(read_ret);
    if (!write_ret)
    {
        close_conn();
    }
    modfd(m_epollfd, m_sockfd, EPOLLOUT, m_TRIGMode);
}

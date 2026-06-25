#include "httplib.h"

#include <map>
#include <mutex>
#include <string>
#include <vector>
#include <optional>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <sstream>

#include "models.hpp"
#include "security.hpp"
#include "database.hpp"
#include "route_finder.hpp"

using namespace std;
using namespace router;


static mutex g_db_mutex;
static Database*  g_db = nullptr;

struct Session { string login; string role; };
static mutex g_sess_mutex;
static map<string, Session> g_sessions;

static string env_or(const char* k, const string& d = "") {
    const char* v = getenv(k); return v ? string(v) : d;
}

static string esc(const string& s) {
    string out; out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;";  break;
            case '<': out += "&lt;";   break;
            case '>': out += "&gt;";   break;
            case '"': out += "&quot;"; break;
            case '\'':out += "&#39;";  break;
            default:  out += c;
        }
    }
    return out;
}

static string role_ru(const string& r) {
    if (r == "admin")    return "Администратор";
    if (r == "operator") return "Оператор";
    if (r == "client")   return "Клиент";
    return r;
}


static bool can_manage(const string& role) { return role == "operator" || role == "admin"; }
static bool can_admin(const string& role)  { return role == "admin"; }


static bool parse_double(const string& s, double& out) {
    if (s.empty()) return false;
    char* end = nullptr;
    out = strtod(s.c_str(), &end);
    return end != s.c_str() && *end == '\0' && isfinite(out);
}

static optional<Session> current_session(const httplib::Request& req) {
    string cookie = req.get_header_value("Cookie");
    const string key = "session=";
    auto pos = cookie.find(key);
    if (pos == string::npos) return nullopt;
    string token = cookie.substr(pos + key.size());
    auto end = token.find(';');
    if (end != string::npos) token = token.substr(0, end);

    lock_guard<mutex> lk(g_sess_mutex);
    auto it = g_sessions.find(token);
    if (it == g_sessions.end()) return nullopt;
    return it->second;
}


static const char* PAGE_HEAD = R"HTML(<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RailRouter</title>
<style>
  body{font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;background:#eef2f6;
       margin:0;color:#1f2a37}
  .wrap{max-width:920px;margin:24px auto;padding:0 16px}
  .card{background:#fff;border-radius:12px;padding:20px 22px;margin-bottom:16px;
        box-shadow:0 1px 4px rgba(0,0,0,.08)}
  h1{font-size:22px;margin:0 0 4px} h2{font-size:17px;margin:0 0 12px;color:#374151}
  label{display:block;font-size:13px;color:#4b5563;margin:10px 0 4px}
  input,select{width:100%;padding:9px 10px;border:1px solid #cbd5e1;border-radius:8px;
        font-size:15px;box-sizing:border-box;background:#fff}
  button{background:#2563eb;color:#fff;border:0;border-radius:8px;
        padding:10px 16px;font-size:15px;cursor:pointer}
  button:hover{background:#1d4ed8}
  .btn-add{margin-top:14px}
  .btn-danger{background:#dc2626;padding:6px 12px;font-size:13px}
  .btn-danger:hover{background:#b91c1c}
  table{width:100%;border-collapse:collapse;font-size:14px}
  th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #eceff3;vertical-align:middle}
  th{color:#6b7280;font-weight:600}
  .topbar{display:flex;justify-content:space-between;align-items:center}
  .pill{display:inline-block;background:#eef2ff;color:#3730a3;border-radius:999px;
        padding:2px 10px;font-size:13px}
  .err{background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;border-radius:8px;
        padding:10px 12px;font-size:14px}
  .ok{background:#ecfdf5;color:#065f46;border:1px solid #a7f3d0;border-radius:8px;
        padding:12px 14px}
  .muted{color:#6b7280;font-size:14px}
  .grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
  .grid3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px}
  a{color:#2563eb;text-decoration:none} a:hover{text-decoration:underline}
  .inline{display:inline}
</style></head><body><div class="wrap">)HTML";

static const char* PAGE_FOOT = "</div></body></html>";

static string banner_ok(const string& m)  { return "<div class='card'><div class='ok'>"  + esc(m) + "</div></div>"; }
static string banner_err(const string& m) { return "<div class='card'><div class='err'>" + esc(m) + "</div></div>"; }


static string page_login(const string& error) {
    ostringstream s;
    s << PAGE_HEAD;
    s << "<div class='card'><h1>RailRouter</h1>"
         "<p class='muted'>Формирование логистических маршрутов железнодорожных грузов</p></div>";
    s << "<div class='card'><h2>Вход в систему</h2>";
    if (!error.empty()) s << "<div class='err'>" << esc(error) << "</div>";
    s << "<form method='post' action='/login'>"
         "<label>Логин</label><input name='login' autofocus>"
         "<label>Пароль</label><input name='password' type='password'>"
         "<button class='btn-add' type='submit'>Войти</button></form>"
         "<p class='muted' style='margin-top:14px'>Нет аккаунта? "
         "<a href='/register'>Зарегистрироваться</a></p>";
    s << "</div>" << PAGE_FOOT;
    return s.str();
}


static string page_register(const string& error, const string& okmsg) {
    ostringstream s;
    s << PAGE_HEAD;
    s << "<div class='card'><h1>Регистрация</h1>"
         "<p class='muted'>Создание новой учётной записи</p></div>";
    s << "<div class='card'>";
    if (!error.empty()) s << "<div class='err'>" << esc(error) << "</div>";
    if (!okmsg.empty()) s << "<div class='ok'>" << esc(okmsg) << "</div>";
    s << "<form method='post' action='/register'>"
         "<label>Логин (латиница, цифры, _, 3–32 символа)</label><input name='login' autofocus>"
         "<label>Пароль (не короче 6 символов)</label><input name='password' type='password'>"
         "<label>Роль</label><select name='role' id='role'>"
         "<option value='operator'>Оператор (маршруты + управление сетью)</option>"
         "<option value='client'>Клиент (построение маршрутов и просмотр сети)</option>"
         "</select>"
         "<div id='cwrap'><label>Логин компании</label>"
         "<input name='company' placeholder='выдаётся компанией'></div>"
         "<button class='btn-add' type='submit'>Зарегистрироваться</button></form>"
         "<p class='muted' style='margin-top:14px'>"
         "<a href='/'>Вернуться ко входу</a></p>";


    s << "<script>"
         "var rl=document.getElementById('role'),cw=document.getElementById('cwrap');"
         "function tg(){cw.style.display=(rl.value==='operator')?'block':'none';}"
         "rl.addEventListener('change',tg);tg();"
         "</script>";
    s << "</div>" << PAGE_FOOT;
    return s.str();
}


static string route_form(const vector<Station>& stations) {
    ostringstream s;
    s << "<div class='card'><h2>Построение маршрута</h2>"
         "<form method='post' action='/route'>";
    auto select = [&](const char* name, const char* label) {
        s << "<div><label>" << label << "</label><select name='" << name << "'>";
        for (const auto& st : stations)
            s << "<option value='" << esc(st.code) << "'>"
              << esc(st.code) << " - " << esc(st.name) << "</option>";
        s << "</select></div>";
    };
    s << "<div class='grid2'>";
    select("from", "Станция отправления");
    select("to",   "Станция назначения");
    s << "</div>";
    s << "<div class='grid2'><div>"
         "<label>Критерий оптимизации</label><select name='crit'>"
         "<option value='distance'>Кратчайшее расстояние</option>"
         "<option value='cost'>Минимальная стоимость</option>"
         "<option value='time'>Минимальное время</option></select></div><div>"
         "<label>Класс опасности груза</label><select name='hazard'>"
         "<option value='0'>Обычный</option>"
         "<option value='1'>Легковоспламеняющийся</option>"
         "<option value='2'>Токсичный</option>"
         "<option value='3'>Взрывоопасный</option></select></div></div>";
    s << "<button class='btn-add' type='submit'>Построить маршрут</button></form></div>";
    return s.str();
}


static string manage_cities(const vector<Station>& stations) {
    ostringstream s;
    s << "<div class='card'><h2>Города (станции)</h2>";
    s << "<form method='post' action='/station/add'>"
         "<div class='grid2'><div><label>Код (латиница/цифры/дефис)</label>"
         "<input name='code' placeholder='напр. OMSK'></div>"
         "<div><label>Название</label><input name='name' placeholder='Омск'></div></div>"
         "<button class='btn-add' type='submit'>Добавить город</button></form>";
    s << "<table style='margin-top:16px'><tr><th>Код</th><th>Название</th><th></th></tr>";
    for (const auto& st : stations) {
        s << "<tr><td>" << esc(st.code) << "</td><td>" << esc(st.name) << "</td>"
             "<td style='text-align:right'>"
             "<form class='inline' method='post' action='/station/delete' "
             "onsubmit=\"return confirm('Удалить город и все его пути?')\">"
             "<input type='hidden' name='id' value='" << st.id << "'>"
             "<button class='btn-danger' type='submit'>Удалить</button></form></td></tr>";
    }
    s << "</table></div>";
    return s.str();
}


static string manage_edges(const vector<Station>& stations,
                                const vector<Edge>& edges,
                                const map<int64_t,string>& code_by_id) {
    ostringstream s;
    s << "<div class='card'><h2>Пути (перегоны)</h2>";
    s << "<form method='post' action='/edge/add'>";
    auto select = [&](const char* name, const char* label) {
        s << "<div><label>" << label << "</label><select name='" << name << "'>";
        for (const auto& st : stations)
            s << "<option value='" << esc(st.code) << "'>" << esc(st.code) << "</option>";
        s << "</select></div>";
    };
    s << "<div class='grid2'>";
    select("from", "Откуда");
    select("to",   "Куда");
    s << "</div><div class='grid3'>"
         "<div><label>Расстояние, км</label><input name='distance' value='100'></div>"
         "<div><label>Стоимость, тыс. руб</label><input name='cost' value='5000'></div>"
         "<div><label>Время, ч</label><input name='time' value='3'></div></div>"
         "<div class='grid2'><div><label>Макс. класс опасности</label>"
         "<select name='hazard'><option value='3'>3 - взрывоопасный</option>"
         "<option value='2'>2 - токсичный</option>"
         "<option value='1'>1 - легковоспламеняющийся</option>"
         "<option value='0'>0 - только обычный</option></select></div>"
         "<div><label>Направление</label><select name='both'>"
         "<option value='1'>В обе стороны</option>"
         "<option value='0'>Только указанное</option></select></div></div>"
         "<button class='btn-add' type='submit'>Добавить путь</button></form>";

    s << "<table style='margin-top:16px'><tr><th>Откуда</th><th>Куда</th>"
         "<th>Км</th><th>Тыс. руб</th><th>Ч</th><th>Опасн.</th><th></th></tr>";
    for (const auto& e : edges) {
        auto fc = code_by_id.find(e.from_id);
        auto tc = code_by_id.find(e.to_id);
        s << "<tr><td>" << esc(fc == code_by_id.end() ? "?" : fc->second) << "</td>"
             "<td>" << esc(tc == code_by_id.end() ? "?" : tc->second) << "</td>"
             "<td>" << e.distance_km << "</td><td>" << e.cost_rub << "</td>"
             "<td>" << e.time_hours << "</td><td>" << e.max_hazard << "</td>"
             "<td style='text-align:right'>"
             "<form class='inline' method='post' action='/edge/delete' "
             "onsubmit=\"return confirm('Удалить путь?')\">"
             "<input type='hidden' name='id' value='" << e.id << "'>"
             "<button class='btn-danger' type='submit'>Удалить</button></form></td></tr>";
    }
    s << "</table></div>";
    return s.str();
}


static string stations_view(const vector<Station>& stations) {
    ostringstream s;
    s << "<div class='card'><h2>Станции сети</h2><table>"
         "<tr><th>Код</th><th>Название</th></tr>";
    for (const auto& st : stations)
        s << "<tr><td>" << esc(st.code) << "</td><td>" << esc(st.name) << "</td></tr>";
    s << "</table></div>";
    return s.str();
}


static string page_dashboard(const Session& sess, const string& top_html) {
    vector<Station> stations;
    vector<Edge> edges;
    vector<User> users;
    vector<AuditEntry> audit;
    {
        lock_guard<mutex> lk(g_db_mutex);
        stations = g_db->load_stations();
        if (can_manage(sess.role)) edges = g_db->load_edges();
        if (can_admin(sess.role)) {
            users = g_db->list_users();
            audit = g_db->recent_audit(15);
        }
    }
    map<int64_t,string> code_by_id;
    for (const auto& st : stations) code_by_id[st.id] = st.code;

    ostringstream s;
    s << PAGE_HEAD;
    s << "<div class='card'><div class='topbar'>"
         "<div><h1>RailRouter</h1>"
         "<span class='muted'>Вы вошли как <b>" << esc(sess.login)
      << "</b></span> <span class='pill'>" << esc(role_ru(sess.role)) << "</span></div>"
         "<a href='/logout'>Выйти</a></div></div>";

    if (!top_html.empty()) s << top_html;

    s << route_form(stations);

    if (can_manage(sess.role)) {
        s << manage_cities(stations);
        s << manage_edges(stations, edges, code_by_id);
    } else {
        s << stations_view(stations);
    }

    if (can_admin(sess.role)) {
        s << "<div class='card'><h2>Логин компании</h2>"
             "<form method='post' action='/company/set'>"
             "<label>Новый логин компании</label>"
             "<input name='code' placeholder='новый код'>"
             "<button class='btn-add' type='submit'>Сохранить новый код</button></form></div>";

        s << "<div class='card'><h2>Пользователи системы</h2><table>"
             "<tr><th>Логин</th><th>Роль</th><th></th></tr>";
        for (const auto& u : users) {
            s << "<tr><td>" << esc(u.login) << "</td><td>" << esc(role_ru(u.role)) << "</td>"
                 "<td style='text-align:right'>";
            if (u.login == sess.login) {
                s << "<span class='muted'>это вы</span>";
            } else {
                s << "<form class='inline' method='post' action='/user/delete' "
                     "onsubmit=\"return confirm('Удалить пользователя?')\">"
                     "<input type='hidden' name='login' value='" << esc(u.login) << "'>"
                     "<button class='btn-danger' type='submit'>Удалить</button></form>";
            }
            s << "</td></tr>";
        }
        s << "</table></div>";

        s << "<div class='card'><h2>Журнал аудита (последние записи)</h2><table>"
             "<tr><th>Время</th><th>Логин</th><th>Действие</th><th>Детали</th></tr>";
        for (const auto& a : audit)
            s << "<tr><td>" << esc(a.ts) << "</td><td>" << esc(a.login)
              << "</td><td>" << esc(a.action) << "</td><td>" << esc(a.details)
              << "</td></tr>";
        s << "</table></div>";
    }

    s << PAGE_FOOT;
    return s.str();
}


static string build_route_result(const Session& sess,
                                       const string& from_code,
                                       const string& to_code,
                                       const string& crit_str,
                                       int hazard_int) {
    if (!security::is_valid_station_code(from_code) ||
        !security::is_valid_station_code(to_code))
        return banner_err("Некорректный код станции.");

    Criterion crit = Criterion::Distance;
    if (crit_str == "cost") crit = Criterion::Cost;
    else if (crit_str == "time") crit = Criterion::Time;
    if (hazard_int < 0 || hazard_int > 3) hazard_int = 0;
    HazardClass hazard = static_cast<HazardClass>(hazard_int);

    Route route; vector<Station> stations;
    optional<int64_t> from_id, to_id;
    {
        lock_guard<mutex> lk(g_db_mutex);
        from_id = g_db->station_id_by_code(from_code);
        to_id   = g_db->station_id_by_code(to_code);
        if (from_id && to_id) {
            stations   = g_db->load_stations();
            auto edges = g_db->load_edges();
            RouteFinder finder(stations, edges);
            route = finder.find(*from_id, *to_id, crit, hazard);
        }
        g_db->write_audit(sess.login, route.found ? "route_built" : "route_failed",
                          from_code + "->" + to_code);
    }
    if (!from_id || !to_id) return banner_err("Станция не найдена в справочнике.");
    if (!route.found)
        return banner_err("Маршрут не найден (с учётом ограничений по классу опасности).");

    map<int64_t, string> code_by_id;
    for (const auto& st : stations) code_by_id[st.id] = st.code;

    ostringstream s;
    s << "<div class='card'><div class='ok'><b>Маршрут построен.</b></div>"
         "<p><b>Путь:</b> ";
    for (size_t i = 0; i < route.station_ids.size(); ++i) {
        if (i) s << " → ";
        s << esc(code_by_id[route.station_ids[i]]);
    }
    s << "</p><table><tr><th>Расстояние, км</th><th>Стоимость, тыс. руб</th><th>Время, ч</th></tr>"
         "<tr><td>" << route.total_distance_km << "</td><td>" << route.total_cost_rub
      << "</td><td>" << route.total_time_hours << "</td></tr></table></div>";
    return s.str();
}


int main() {
    const string conn = env_or(
        "RCR_DB_CONN",
        "host=db port=5432 dbname=rcr user=app password=" +
        env_or("APP_DB_PASSWORD", "app_pass_123") + " sslmode=prefer");
    try { g_db = new Database(conn); }
    catch (const exception& e) {
        fprintf(stderr, "Не удалось подключиться к БД: %s\n", e.what());
        return 1;
    }

    httplib::Server svr;
    const string CT = "text/html; charset=utf-8";


    svr.Get("/", [&](const httplib::Request& req, httplib::Response& res) {
        auto sess = current_session(req);
        if (!sess) { res.set_content(page_login(""), CT); return; }
        res.set_content(page_dashboard(*sess, ""), CT);
    });


    svr.Get("/register", [&](const httplib::Request&, httplib::Response& res) {
        res.set_content(page_register("", ""), CT);
    });


    svr.Post("/register", [&](const httplib::Request& req, httplib::Response& res) {
        string login = req.get_param_value("login");
        string pass  = req.get_param_value("password");
        string role  = req.get_param_value("role");
        string company = req.get_param_value("company");

        if (!security::is_valid_login(login))
            { res.set_content(page_register("Некорректный логин (3–32, латиница/цифры/_).", ""), CT); return; }
        if (!security::is_valid_password(pass))
            { res.set_content(page_register("Пароль должен быть не короче 6 символов.", ""), CT); return; }
        if (role != "operator" && role != "client")
            { res.set_content(page_register("Недопустимая роль.", ""), CT); return; }

        try {
            if (role == "operator") {
                string c_salt, c_hash;
                {
                    lock_guard<mutex> lk(g_db_mutex);
                    c_salt = g_db->get_setting("company_salt").value_or("");
                    c_hash = g_db->get_setting("company_hash").value_or("");
                }
                bool company_ok = !c_salt.empty() && !c_hash.empty() &&
                    security::constant_time_equals(
                        security::hash_password(company, c_salt), c_hash);
                if (!company_ok) {
                    res.set_content(page_register("Неверный логин компании.", ""), CT);
                    return;
                }
            }
            string salt = security::generate_salt();
            string hash = security::hash_password(pass, salt);
            {
                lock_guard<mutex> lk(g_db_mutex);
                g_db->create_user(login, role, salt, hash);
                g_db->write_audit(login, "register", "role=" + role);
            }
        } catch (const exception&) {
            res.set_content(page_register("Логин уже занят или произошла ошибка.", ""), CT);
            return;
        }
        res.set_content(page_register("", "Регистрация успешна. Теперь войдите."), CT);
    });


    svr.Post("/login", [&](const httplib::Request& req, httplib::Response& res) {
        string login = req.get_param_value("login");
        string pass  = req.get_param_value("password");
        if (!security::is_valid_login(login))
            { res.set_content(page_login("Неверный логин или пароль"), CT); return; }

        optional<User> user; bool ok = false;
        {
            lock_guard<mutex> lk(g_db_mutex);
            user = g_db->find_user(login);
            ok = user && security::verify_password(pass, *user);
            g_db->write_audit(login, ok ? "login_ok" : "login_failed", "");
        }
        if (!ok) { res.set_content(page_login("Неверный логин или пароль"), CT); return; }

        string token = security::generate_session_token();
        {
            lock_guard<mutex> lk(g_sess_mutex);
            g_sessions[token] = Session{user->login, user->role};
        }
        res.set_header("Set-Cookie", "session=" + token + "; HttpOnly; Path=/; SameSite=Lax");
        res.set_redirect("/");
    });


    svr.Get("/logout", [&](const httplib::Request& req, httplib::Response& res) {
        string cookie = req.get_header_value("Cookie");
        auto pos = cookie.find("session=");
        if (pos != string::npos) {
            string token = cookie.substr(pos + 8);
            auto end = token.find(';'); if (end != string::npos) token = token.substr(0, end);
            lock_guard<mutex> lk(g_sess_mutex);
            g_sessions.erase(token);
        }
        res.set_header("Set-Cookie", "session=; HttpOnly; Path=/; Max-Age=0");
        res.set_redirect("/");
    });


    svr.Post("/route", [&](const httplib::Request& req, httplib::Response& res) {
        auto sess = current_session(req);
        if (!sess) { res.set_redirect("/"); return; }
        int hazard = atoi(req.get_param_value("hazard").c_str());
        string result = build_route_result(*sess,
            req.get_param_value("from"), req.get_param_value("to"),
            req.get_param_value("crit"), hazard);
        res.set_content(page_dashboard(*sess, result), CT);
    });


    svr.Post("/station/add", [&](const httplib::Request& req, httplib::Response& res) {
        auto sess = current_session(req);
        if (!sess) { res.set_redirect("/"); return; }
        if (!can_manage(sess->role))
            { res.set_content(page_dashboard(*sess, banner_err("Недостаточно прав.")), CT); return; }

        string code = req.get_param_value("code");
        string name = req.get_param_value("name");
        string top;
        if (!security::is_valid_station_code(code)) {
            top = banner_err("Некорректный код города.");
        } else if (name.empty() || name.size() > 128 || !security::has_no_control_chars(name)) {
            top = banner_err("Некорректное название города.");
        } else {
            try {
                lock_guard<mutex> lk(g_db_mutex);
                g_db->add_station(code, name);
                g_db->write_audit(sess->login, "station_add", code);
                top = banner_ok("Город добавлен: " + code);
            } catch (const exception&) {
                top = banner_err("Не удалось добавить (возможно, код уже существует).");
            }
        }
        res.set_content(page_dashboard(*sess, top), CT);
    });


    svr.Post("/station/delete", [&](const httplib::Request& req, httplib::Response& res) {
        auto sess = current_session(req);
        if (!sess) { res.set_redirect("/"); return; }
        if (!can_manage(sess->role))
            { res.set_content(page_dashboard(*sess, banner_err("Недостаточно прав.")), CT); return; }
        int64_t id = atoll(req.get_param_value("id").c_str());
        string top;
        try {
            lock_guard<mutex> lk(g_db_mutex);
            g_db->delete_station(id);
            g_db->write_audit(sess->login, "station_delete", to_string(id));
            top = banner_ok("Город удалён (вместе со связанными путями).");
        } catch (const exception&) { top = banner_err("Не удалось удалить город."); }
        res.set_content(page_dashboard(*sess, top), CT);
    });


    svr.Post("/edge/add", [&](const httplib::Request& req, httplib::Response& res) {
        auto sess = current_session(req);
        if (!sess) { res.set_redirect("/"); return; }
        if (!can_manage(sess->role))
            { res.set_content(page_dashboard(*sess, banner_err("Недостаточно прав.")), CT); return; }

        string from = req.get_param_value("from");
        string to   = req.get_param_value("to");
        int hazard = atoi(req.get_param_value("hazard").c_str());
        bool both = req.get_param_value("both") == "1";
        double dist = 0, cost = 0, time = 0;
        string top;

        if (!security::is_valid_station_code(from) || !security::is_valid_station_code(to)) {
            top = banner_err("Некорректные коды станций.");
        } else if (from == to) {
            top = banner_err("Начальная и конечная станции совпадают.");
        } else if (!parse_double(req.get_param_value("distance"), dist) || dist <= 0 ||
                   !parse_double(req.get_param_value("cost"), cost) || cost < 0 ||
                   !parse_double(req.get_param_value("time"), time) || time <= 0) {
            top = banner_err("Некорректные числовые параметры пути.");
        } else if (hazard < 0 || hazard > 3) {
            top = banner_err("Некорректный класс опасности.");
        } else {
            try {
                lock_guard<mutex> lk(g_db_mutex);
                auto fid = g_db->station_id_by_code(from);
                auto tid = g_db->station_id_by_code(to);
                if (!fid || !tid) {
                    top = banner_err("Станция не найдена.");
                } else {
                    g_db->add_edge(*fid, *tid, dist, cost, time, hazard, false);
                    if (both) g_db->add_edge(*tid, *fid, dist, cost, time, hazard, false);
                    g_db->write_audit(sess->login, "edge_add", from + "->" + to);
                    top = banner_ok("Путь добавлен: " + from + " -> " + to +
                                    (both ? " (в обе стороны)" : ""));
                }
            } catch (const exception&) { top = banner_err("Не удалось добавить путь."); }
        }
        res.set_content(page_dashboard(*sess, top), CT);
    });


    svr.Post("/edge/delete", [&](const httplib::Request& req, httplib::Response& res) {
        auto sess = current_session(req);
        if (!sess) { res.set_redirect("/"); return; }
        if (!can_manage(sess->role))
            { res.set_content(page_dashboard(*sess, banner_err("Недостаточно прав.")), CT); return; }
        int64_t id = atoll(req.get_param_value("id").c_str());
        string top;
        try {
            lock_guard<mutex> lk(g_db_mutex);
            g_db->delete_edge(id);
            g_db->write_audit(sess->login, "edge_delete", to_string(id));
            top = banner_ok("Путь удалён.");
        } catch (const exception&) { top = banner_err("Не удалось удалить путь."); }
        res.set_content(page_dashboard(*sess, top), CT);
    });


    svr.Post("/user/delete", [&](const httplib::Request& req, httplib::Response& res) {
        auto sess = current_session(req);
        if (!sess) { res.set_redirect("/"); return; }
        if (!can_admin(sess->role))
            { res.set_content(page_dashboard(*sess, banner_err("Недостаточно прав.")), CT); return; }
        string login = req.get_param_value("login");
        string top;
        if (login == sess->login) {
            top = banner_err("Нельзя удалить собственную учётную запись.");
        } else {
            try {
                lock_guard<mutex> lk(g_db_mutex);
                g_db->delete_user(login);
                g_db->write_audit(sess->login, "user_delete", login);
                top = banner_ok("Пользователь удалён: " + login);
            } catch (const exception&) { top = banner_err("Не удалось удалить пользователя."); }
        }
        res.set_content(page_dashboard(*sess, top), CT);
    });


    svr.Post("/company/set", [&](const httplib::Request& req, httplib::Response& res) {
        auto sess = current_session(req);
        if (!sess) { res.set_redirect("/"); return; }
        if (!can_admin(sess->role))
            { res.set_content(page_dashboard(*sess, banner_err("Недостаточно прав.")), CT); return; }
        string code = req.get_param_value("code");
        string top;
        if (code.empty() || code.size() > 64 || !security::has_no_control_chars(code)) {
            top = banner_err("Логин компании: 1–64 символа, без управляющих символов.");
        } else {
            try {
                string c_salt = security::generate_salt();
                string c_hash = security::hash_password(code, c_salt);
                lock_guard<mutex> lk(g_db_mutex);
                g_db->set_setting("company_salt", c_salt);
                g_db->set_setting("company_hash", c_hash);
                g_db->write_audit(sess->login, "company_set", "");
                top = banner_ok("Логин компании обновлён.");
            } catch (const exception&) { top = banner_err("Не удалось сохранить логин компании."); }
        }
        res.set_content(page_dashboard(*sess, top), CT);
    });

    const int port = atoi(env_or("RCR_WEB_PORT", "8080").c_str());
    printf("RailRouter web-интерфейс запущен. Откройте http://localhost:%d\n", port);
    svr.listen("0.0.0.0", port);
    return 0;
}

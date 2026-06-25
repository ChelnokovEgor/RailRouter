#include "database.hpp"

#include <pqxx/pqxx>
#include <stdexcept>

using namespace std;


namespace router {


struct Database::Impl {
    pqxx::connection conn;
    explicit Impl(const string& cs) : conn(cs) {}
};

Database::Database(const string& conn_string)
    : impl_(new Impl(conn_string)) {
    if (!impl_->conn.is_open())
        throw runtime_error("Не удалось открыть соединение с БД");
}

Database::~Database() { delete impl_; }

vector<Station> Database::load_stations() {
    pqxx::work tx{impl_->conn};
    pqxx::result r = tx.exec("SELECT id, code, name FROM stations ORDER BY id");
    tx.commit();

    vector<Station> out;
    out.reserve(r.size());
    for (const auto& row : r) {
        out.push_back(Station{
            row["id"].as<int64_t>(),
            row["code"].as<string>(),
            row["name"].as<string>(),
        });
    }
    return out;
}

vector<Edge> Database::load_edges() {
    pqxx::work tx{impl_->conn};
    pqxx::result r = tx.exec(
        "SELECT id, from_id, to_id, distance_km, cost_rub, time_hours, "
        "max_hazard FROM edges ORDER BY id");
    tx.commit();

    vector<Edge> out;
    out.reserve(r.size());
    for (const auto& row : r) {
        Edge e;
        e.from_id     = row["from_id"].as<int64_t>();
        e.to_id       = row["to_id"].as<int64_t>();
        e.distance_km = row["distance_km"].as<double>();
        e.cost_rub    = row["cost_rub"].as<double>();
        e.time_hours  = row["time_hours"].as<double>();
        e.max_hazard  = row["max_hazard"].as<int>();
        e.id          = row["id"].as<int64_t>();
        out.push_back(e);
    }
    return out;
}

optional<int64_t> Database::station_id_by_code(const string& code) {
    pqxx::work tx{impl_->conn};
    pqxx::result r = tx.exec_params(
        "SELECT id FROM stations WHERE code = $1", code);
    tx.commit();
    if (r.empty()) return nullopt;
    return r[0]["id"].as<int64_t>();
}

int64_t Database::add_station(const string& code, const string& name) {
    pqxx::work tx{impl_->conn};
    pqxx::result r = tx.exec_params(
        "INSERT INTO stations(code, name) VALUES ($1, $2) RETURNING id",
        code, name);
    tx.commit();
    return r[0]["id"].as<int64_t>();
}

void Database::delete_station(int64_t id) {
    pqxx::work tx{impl_->conn};
    tx.exec_params("DELETE FROM edges WHERE from_id = $1 OR to_id = $1", id);
    tx.exec_params("DELETE FROM stations WHERE id = $1", id);
    tx.commit();
}

void Database::add_edge(int64_t from_id, int64_t to_id, double distance_km,
                        double cost_rub, double time_hours, int max_hazard,
                        bool electrified) {
    pqxx::work tx{impl_->conn};
    tx.exec_params(
        "INSERT INTO edges(from_id, to_id, distance_km, cost_rub, time_hours, "
        "max_hazard, electrified) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        from_id, to_id, distance_km, cost_rub, time_hours, max_hazard, electrified);
    tx.commit();
}

void Database::delete_edge(int64_t id) {
    pqxx::work tx{impl_->conn};
    tx.exec_params("DELETE FROM edges WHERE id = $1", id);
    tx.commit();
}

optional<User> Database::find_user(const string& login) {
    pqxx::work tx{impl_->conn};
    pqxx::result r = tx.exec_params(
        "SELECT id, login, role, salt_hex, hash_hex "
        "FROM users WHERE login = $1", login);
    tx.commit();
    if (r.empty()) return nullopt;

    const auto& row = r[0];
    return User{
        row["id"].as<int64_t>(),
        row["login"].as<string>(),
        row["role"].as<string>(),
        row["salt_hex"].as<string>(),
        row["hash_hex"].as<string>()
    };
}

void Database::create_user(const string& login, const string& role,
                           const string& salt_hex, const string& hash_hex) {
    pqxx::work tx{impl_->conn};
    tx.exec_params(
        "INSERT INTO users(login, role, salt_hex, hash_hex) "
        "VALUES ($1, $2, $3, $4)",
        login, role, salt_hex, hash_hex);
    tx.commit();
}

void Database::delete_user(const string& login) {
    pqxx::work tx{impl_->conn};
    tx.exec_params("DELETE FROM users WHERE login = $1", login);
    tx.commit();
}

void Database::write_audit(const string& login, const string& action,
                           const string& details) {
    pqxx::work tx{impl_->conn};
    tx.exec_params(
        "INSERT INTO audit_log(login, action, details, ts) "
        "VALUES ($1, $2, $3, now())",
        login, action, details);
    tx.commit();
}

vector<User> Database::list_users() {
    pqxx::work tx{impl_->conn};
    pqxx::result r = tx.exec(
        "SELECT id, login, role FROM users ORDER BY login");
    tx.commit();

    vector<User> out;
    out.reserve(r.size());
    for (const auto& row : r) {
        User u;
        u.id    = row["id"].as<int64_t>();
        u.login = row["login"].as<string>();
        u.role  = row["role"].as<string>();
        out.push_back(move(u));
    }
    return out;
}

vector<AuditEntry> Database::recent_audit(int limit) {
    pqxx::work tx{impl_->conn};
    pqxx::result r = tx.exec_params(
        "SELECT login, action, details, to_char(ts, 'YYYY-MM-DD HH24:MI:SS') AS ts "
        "FROM audit_log ORDER BY ts DESC LIMIT $1", limit);
    tx.commit();

    vector<AuditEntry> out;
    out.reserve(r.size());
    for (const auto& row : r) {
        out.push_back(AuditEntry{
            row["login"].as<string>(),
            row["action"].as<string>(),
            row["details"].as<string>(),
            row["ts"].as<string>()
        });
    }
    return out;
}

optional<string> Database::get_setting(const string& key) {
    pqxx::work tx{impl_->conn};
    pqxx::result r = tx.exec_params("SELECT value FROM settings WHERE key = $1", key);
    tx.commit();
    if (r.empty()) return nullopt;
    return r[0]["value"].as<string>();
}

void Database::set_setting(const string& key, const string& value) {
    pqxx::work tx{impl_->conn};
    tx.exec_params(
        "INSERT INTO settings(key, value) VALUES ($1, $2) "
        "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        key, value);
    tx.commit();
}

}
